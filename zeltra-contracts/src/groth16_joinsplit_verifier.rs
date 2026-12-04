//! Groth16 Verifier for Universal 2-in-2-out JoinSplitCircuit (BLS12-381, 16 Public Inputs, DEC-057 Flat-UTXO)
//!
//! Implements on-chain verification using EIP-2537 precompiles per DEC-036C & DEC-057:
//! - 0x0c (BLS12_G1_MSM): multi-scalar multiplication for 17 IC points (2,720 bytes)
//! - 0x0f (BLS12_PAIRING_CHECK): 4-pairing equation check (1,536 bytes)

use alloc::vec::Vec;
use stylus_sdk::abi::Bytes;
use stylus_sdk::call::RawCall;

use crate::constants::{BLS12_G1_MSM, BLS12_PAIRING_CHECK};
use crate::storage::Zeltra;

// ─── JoinSplitCircuit Trusted Setup VK Constants ────────────────────────────
// Circuit: Universal JoinSplitCircuit (16 public inputs, DEC-057 Flat-UTXO) over BLS12-381
// Seed: JOINSPLIT_CIRCUIT_SETUP_SEED in zeltra-core (0x4E696D6275734A53)

pub const JOINSPLIT_VK_ALPHA_G1: [u8; 128] = alloy_primitives::hex!(
    "0000000000000000000000000000000009658e0abc25967aa646473c13b1a76777acaddc4e6c100077a568e5aa0660911ba11cd7c825c6ecfc3730156af584bd000000000000000000000000000000000a334c6f9cfbd069169abb2113f6281d10bf75f4adf47b80e7f070c2c84fb0175f2e559d6e71234b006ec3984b631660"
);

pub const JOINSPLIT_VK_BETA_G2: [u8; 256] = alloy_primitives::hex!(
    "000000000000000000000000000000000684de7aeeb28576d189d1d482ed1a10a9c3cc838ee4b589889432a2c3095542cb0f81a3e68bf24761391410e1917dc20000000000000000000000000000000014e09c81ccc2e2b9cb08747d5c31fc0dacba19cad2b2122ca12c5a488fa2f13d5919a8c3527d1ba354a71562ac2cafa500000000000000000000000000000000151efaae2dff60ef9b7b08cf2c536c4635765764330cbed47d3c964a9350a0edc901c453547830e494a4c20c8d58ca41000000000000000000000000000000000d24cd527c066a920012f5841ca762d3e7e56198557614eab85d2019c47848e7068b71456910bfe5c2d89e7fdd9e6d4e"
);

pub const JOINSPLIT_VK_GAMMA_G2: [u8; 256] = alloy_primitives::hex!(
    "00000000000000000000000000000000016dad079fb5c17ad1250c488d7df574b09b1dc39ab4c8675045ef9dec23af61a54240e1c1820e21f031daa67b67e23e0000000000000000000000000000000001218c7777b636f17e9155a59e816e67c5334f10f1b2e84659107541ad42ccaf9f5a9dac53b1ba6b91350066e29dbd32000000000000000000000000000000000a2545a2758fffd9e046f8481b55b196937b5f61cce3c3d3ddccb8b993d32b6872a320936a1aa8c75e54e49a6ace603600000000000000000000000000000000168bf9a293a4bd0147e282484688ea6d4a90596251c4e9606dd3139783b8c74c5ffb385523afcf8c5c0327c170816dfa"
);

pub const JOINSPLIT_VK_DELTA_G2: [u8; 256] = alloy_primitives::hex!(
    "00000000000000000000000000000000160cfce2005d81b6b95eff3732944bebab4d31e800a080be4ffe9fbc74971c7b32f680d0f15b7f4c54f9f50ac22da50100000000000000000000000000000000149a5686231a1ccb1bc8bbfc84ebf8198500403a8d7b643b9a90f0e1f294ac8c3642451862293ca8ebe106305d8a950700000000000000000000000000000000010188cc78d64ca0b9b563e9bb03f716e0900bd1def668f07617ca74d3c083a19ca11158d16f30966d06e38b62381ea3000000000000000000000000000000000bddb1c381b83cdbebc715166320452b4bb10cece2efa7b0a50957fd981be65d8cbb31654f1482cf268e480649130ae6"
);

pub const JOINSPLIT_VK_IC: [[u8; 128]; 17] = [
    // IC[0]
    alloy_primitives::hex!("000000000000000000000000000000000004fbb0d857a33f120b7b4190120ca617867fc5556b67f1ed6aa397ae037297bf1a277da87dc2722ea54a9d2bae4c93000000000000000000000000000000001536e2ecf0917ec83786190486e99d66c61a1943a5575635ceb8d9895df97e1086ad912f5a10c6798e340beddf5e594d"),
    // IC[1] - note_root
    alloy_primitives::hex!("000000000000000000000000000000000af5e0e57e525e5586d64e9bb96a0605cd3b9a9ce986c392b04be2b8cae89b6bb971739b06a7da3f25066c6a83717b70000000000000000000000000000000000e96ea2217017ce1a4f0d5ad72406b54abab7c359933524238afd2e8b957a46ad678ddb261ca20bb4a93a3acfe85e757"),
    // IC[2] - leaf_count
    alloy_primitives::hex!("0000000000000000000000000000000018f16b0057971d5f7a30571a177ab01f6ff9c0fc9d7fb194f9f21f687cceb5448ddc667cbbdd05229ab05cdab309b472000000000000000000000000000000000fbcd0de0ade2fd37d8aeb29902e2281cc5ae79e84831faa2e34e6869d14fdf03a6653c8006fb99dc0e6219580133860"),
    // IC[3] - input_nullifier_1
    alloy_primitives::hex!("00000000000000000000000000000000010e5acdf5cb32fe273aaf5f1d9730a2df14b11f5255e1962d332ea0aed0a8d62cb4824d9482fd2036d31f7645a0204200000000000000000000000000000000016a7d8c4c34a18e281bc45ee51acf62db9df21a84b9c493fef4d2228c88d341e7364e442419267c522f71b5979593a5"),
    // IC[4] - input_nullifier_2
    alloy_primitives::hex!("000000000000000000000000000000000439d3a96648d6194fc9c014325453e1f752e2fa24fa295de7df126e6ea319688eb70c33e163a284561be8951da4c9850000000000000000000000000000000015d8557017408ce3b9866a739d6143aff9c903e0045c820a8448b89adab3d5e3ee3a0f3ea4f1a21886257338d10c987a"),
    // IC[5] - output_commitment_1
    alloy_primitives::hex!("0000000000000000000000000000000005befca8adf427f0ff42fdd45121fe7e82596d2ba4829556cdb9d2f80586188e5ad88630dc524692564f110cd32a68ac00000000000000000000000000000000150064e20d6c7d88554b6cd99d2a1d2a90a4247946839dd2fdff62d21495d4448d1c6042f7ca60bca1a98b6fb9f13339"),
    // IC[6] - output_commitment_2
    alloy_primitives::hex!("0000000000000000000000000000000011570786aeeac68c950653c3c25b999353658b6e49c910b82480007a7e0a1113586f32dac8804b4cc458b6cc4ae7a0770000000000000000000000000000000013e5ec06b20c703bb24d6b52afcd2109f568205684c4d89aa7345f4382b86c182b15b5fc046625057fb907e2a72b5fd3"),
    // IC[7] - recipient
    alloy_primitives::hex!("0000000000000000000000000000000008ada1008f16a1d5909ff0f102c90801cd05c9b4d19a83c980bcbfbc25416d93a20aebffe4ef187c4815a5d526fd37140000000000000000000000000000000003f68575e46a0d4aad7ca1cb9aaa083fa5991228ef4334d3c08b93756c3013ffe940fefd426fdb03c0d2b6971acca6ce"),
    // IC[8] - merchant_amount
    alloy_primitives::hex!("0000000000000000000000000000000000609333606994a55c1ae20275a19785d1391f1eec72d6e256d40d7683d2b7485c410b1cdef998e123200b0d08e2ad510000000000000000000000000000000015f07a1a5bceb7a956bcb2e46b09390868385c15fbe3c0b727b5b2049cdd0e72a79d7b68cfe6945c24c43f9e14d528e0"),
    // IC[9] - protocol_fee
    alloy_primitives::hex!("0000000000000000000000000000000017548e599beec16033f86d096751ac92b21a422934035939bc76e09b025dad404a24c69fe1012ce4b357ba8acbbaa86000000000000000000000000000000000100ab4cd1bea8a21387730c9a32eda7b2c3ff73e5dec03f5dbb414fbbfe859f5f704fdca2b04b8721f02e31572357359"),
    // IC[10] - execution_fee
    alloy_primitives::hex!("0000000000000000000000000000000013d973382d898badb63a3b45ee4c57ef55c5bb67df13a08d16c5793df084862b3b9107fdce4047cf2d589ef24307186500000000000000000000000000000000138f02773bd0072afb14bb48ed233c80017f3c8c4ce35c283944fca4203461ff3e0a7b5d3124b27b4c1e0b95c1d2fed8"),
    // IC[11] - quote_hash_hi
    alloy_primitives::hex!("00000000000000000000000000000000010d4b860f4b080d94199c0e26bd7236ff4ec1a13e3fb9b318c69134d2000f1b6c130c1bfb865e5decc98f482e879dd100000000000000000000000000000000122db97e2d5e45cb51cdfb454799c133eba782a690cd49e341539dd16c23cde1a477687d8b69064fbd945b0c9eda11f3"),
    // IC[12] - quote_hash_lo
    alloy_primitives::hex!("000000000000000000000000000000001516032129119eab03a0355f09fa5a76d6686be2153bd06fc9757a0fd1622116f824e31a174f7442e6fbf830ee22cdcf00000000000000000000000000000000107198cd3aa1f82e2f7c081ce4eb50c67ad5e2127d2b6374b0df182568f89c86553bf7e9bde4e8ce4115c550fa598bb9"),
    // IC[13] - chain_id
    alloy_primitives::hex!("0000000000000000000000000000000002be58507382e6a8beafc38f5073b2c19bdb6b0fdc6d8a0607cc6821a011df37e28ebbcf06aca331b8a8c0ef9e4cc1c30000000000000000000000000000000003f3a0a589e76097e0235f65dc5fb8bd1dd940b350f4218abe936eb6609d3c4b0d6c85a2e07884f460061603a1faf2f8"),
    // IC[14] - contract_address
    alloy_primitives::hex!("000000000000000000000000000000000fcdfebb1a9321cf60aa47ce209f3cb045ca14861aa9feee6db0ec7fa9f891ae958b9c5730e185ec75f906803390c4bf0000000000000000000000000000000001ff3070796a7e82f0e78ab4146e3f71a0490481b9d93a994b2fb2761177b581d59a8866db2eee7115b328cc57fd440f"),
    // IC[15] - expiry
    alloy_primitives::hex!("00000000000000000000000000000000145aa91031487f8eb834f9b27ad0322be77c716dbee9516d6cdedf03c5e2a69c40eb890d77832c3cc98ae87b45785ad9000000000000000000000000000000000d78c310101f1e876028a9aacb89610e07bb9056c67e71ff3e8cf7d627957ba0e8e5106c3ecbdd1edc84205859779ead"),
    // IC[16] - flags_packed
    alloy_primitives::hex!("00000000000000000000000000000000044a6681f5abc7f01799242a9d975c7f86917616109c1795fe55c208dfd699b04e578ef66e7684b9a34113c2bb1e66020000000000000000000000000000000008c9b6cac1a6ee25ce077023e795193925dd00bdf28d592c7277c8b3a3dc1c8503cf36a49c1db87d650423f5a1e6a165"),
];

/// Computes the public inputs linear combination point L = IC_0 + sum_{i=0..15} x_i * IC_{i+1} in G1.
///
/// Implements DEC-057: Encodes 17 points (IC_0 through IC_16) with 17 scalars into 2,720 bytes.
/// - Element 0: (IC_0, 1) where scalar is 1 left-padded to 32 bytes.
/// - Elements 1..16: (IC_{i+1}, public_inputs[i]).
///
/// Executes staticcall to EIP-2537 precompile 0x0c (BLS12_G1_MSM) directly.
pub fn compute_joinsplit_public_inputs_g1(
    public_inputs: &[[u8; 32]; 16],
) -> Result<[u8; 128], Vec<u8>> {
    // 17 points * 160 bytes (128 point + 32 scalar) = 2,720 bytes
    let mut msm_input = Vec::with_capacity(17 * 160);

    // Point 0: IC[0] with scalar 1
    msm_input.extend_from_slice(&JOINSPLIT_VK_IC[0]);
    let mut scalar_one = [0u8; 32];
    scalar_one[31] = 1;
    msm_input.extend_from_slice(&scalar_one);

    // Points 1..=16: IC[i + 1] with public_inputs[i]
    for i in 0..16 {
        msm_input.extend_from_slice(&JOINSPLIT_VK_IC[i + 1]);
        msm_input.extend_from_slice(&public_inputs[i]);
    }

    let host = Zeltra::runtime_host();
    let msm_result = unsafe { RawCall::new_static(&host).call(BLS12_G1_MSM, &msm_input) }
        .map_err(|_| b"G1_MSM_PRECOMPILE_FAILED".to_vec())?;

    if msm_result.len() != 128 {
        return Err(b"INVALID_MSM_RESULT_LENGTH".to_vec());
    }

    let mut out = [0u8; 128];
    out.copy_from_slice(&msm_result);
    Ok(out)
}

/// Verifies a Groth16 proof for JoinSplitCircuit on-chain using EIP-2537 pairing check (0x0f).
///
/// Implements C6.2 & C6.3:
/// Equation: e(-A, B) * e(alpha, beta) * e(L, gamma) * e(C, delta) == 1
/// Buffer: 4 pairs * 384 bytes = 1,536 bytes.
/// Asserts: success == true, returndatasize == 32, and result equals 0x00..01.
pub fn verify_joinsplit_groth16(
    proof_a_neg: &Bytes,
    proof_b: &Bytes,
    proof_c: &Bytes,
    public_inputs_g1: &[u8; 128],
) -> Result<bool, Vec<u8>> {
    if proof_a_neg.len() != 128 || proof_b.len() != 256 || proof_c.len() != 128 {
        return Err(b"INVALID_PROOF_LENGTHS".to_vec());
    }

    // DEC-052: Strict pre-pairing curve point sanitization gates
    crate::types::sanitize_g1_point(proof_a_neg.as_ref())?;
    crate::types::sanitize_g2_point(proof_b.as_ref())?;
    crate::types::sanitize_g1_point(proof_c.as_ref())?;
    crate::types::sanitize_g1_point(public_inputs_g1.as_ref())?;

    // Construct 1536-byte input for BLS12_PAIRING_CHECK (4 pairs)
    let mut input = Vec::with_capacity(1536);
    // Pair 1: -A (G1, 128B) and B (G2, 256B)
    input.extend_from_slice(proof_a_neg);
    input.extend_from_slice(proof_b);
    // Pair 2: alpha (G1, 128B) and beta (G2, 256B)
    input.extend_from_slice(&JOINSPLIT_VK_ALPHA_G1);
    input.extend_from_slice(&JOINSPLIT_VK_BETA_G2);
    // Pair 3: L (G1, 128B) and gamma (G2, 256B)
    input.extend_from_slice(public_inputs_g1);
    input.extend_from_slice(&JOINSPLIT_VK_GAMMA_G2);
    // Pair 4: C (G1, 128B) and delta (G2, 256B)
    input.extend_from_slice(proof_c);
    input.extend_from_slice(&JOINSPLIT_VK_DELTA_G2);

    let host = Zeltra::runtime_host();
    let output = unsafe {
        RawCall::new_static(&host)
            .limit_return_data(0, 32)
            .call(BLS12_PAIRING_CHECK, &input)
    }
    .map_err(|_| b"ZK_PAIRING_PRECOMPILE_CALL_FAILED".to_vec())?;

    // C6.3: Assert returndatasize == 32 and output equals 0x00..01
    if output.len() != 32 || output[..31].iter().any(|b| *b != 0) {
        return Err(b"INVALID_PAIRING_OUTPUT".to_vec());
    }

    Ok(output[31] == 1)
}

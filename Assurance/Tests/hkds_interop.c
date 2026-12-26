/* 2021-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */

#include "keccak.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Verify the cSHAKE256 Email Signature example and empty customization.
 * @return True if the example prefix and the SHAKE compatibility output match.
 * @remarks Uses the first 16 bytes of NIST cSHAKE sample 3. Reentrant, local fixtures.
 */
static bool hkdstest_cshake(void)
{
	const uint8_t message[4U] = { 0U, 1U, 2U, 3U };
	const uint8_t custom[] = "Email Signature";
	const uint8_t prefix[16U] =
	{
		0xD0U, 0x08U, 0x82U, 0x8EU, 0x2BU, 0x80U, 0xACU, 0x9DU,
		0x22U, 0x18U, 0xFFU, 0xEEU, 0x1DU, 0x07U, 0x0CU, 0x48U
	};
	hkds_keccak_state ctx = { 0 };
	uint8_t output[HKDS_KECCAK_256_RATE] = { 0U };
	uint8_t expected[HKDS_KECCAK_256_RATE] = { 0U };
	bool valid;

	hkds_cshake_initialize(&ctx, hkds_keccak_rate_256, message, sizeof(message), custom, 0U, custom, sizeof(custom) - 1U);
	hkds_cshake_squeezeblocks(&ctx, hkds_keccak_rate_256, output, 1U);
	hkds_keccak_dispose(&ctx);
	valid = utils_memory_are_equal(output, prefix, sizeof(prefix));
	hkds_cshake_initialize(&ctx, hkds_keccak_rate_256, message, sizeof(message), custom, 0U, custom, 0U);
	hkds_cshake_squeezeblocks(&ctx, hkds_keccak_rate_256, output, 1U);
	hkds_keccak_dispose(&ctx);
	hkds_shake256_compute(expected, sizeof(expected), message, sizeof(message));

	return valid && utils_memory_are_equal(output, expected, sizeof(output));
}

/**
 * @brief Compare incremental KMAC256 with an OpenSSL 3 reference result.
 * @return True if the entire 160-byte output matches, false otherwise.
 * @remarks Local synthetic data. The key and message contain consecutive byte values from zero.
 */
static bool hkdstest_incremental(void)
{
	const uint8_t custom[] = "HKDS";
	const uint8_t expected[160U] =
	{
		0x69U, 0xE4U, 0x8EU, 0xEEU, 0x1EU, 0xF4U, 0xF6U, 0x83U,
		0xB1U, 0x97U, 0x8AU, 0xADU, 0xE4U, 0x4DU, 0xE5U, 0x4CU,
		0xBCU, 0x02U, 0x13U, 0xB3U, 0xE4U, 0xC7U, 0x08U, 0xB6U,
		0xF0U, 0x2CU, 0xBEU, 0x39U, 0xDEU, 0x99U, 0x4CU, 0x79U,
		0x73U, 0xD7U, 0xDCU, 0x05U, 0x03U, 0x5CU, 0x2CU, 0xD3U,
		0x35U, 0x69U, 0x97U, 0xDCU, 0xE7U, 0x62U, 0x3EU, 0xC8U,
		0xE7U, 0xA1U, 0x80U, 0x3EU, 0x6FU, 0xB7U, 0x98U, 0x3CU,
		0xE0U, 0x04U, 0x52U, 0x0CU, 0x9FU, 0xB7U, 0xA3U, 0x9DU,
		0xFDU, 0x2FU, 0x4AU, 0xD7U, 0xBCU, 0x15U, 0x3DU, 0xA6U,
		0xADU, 0x25U, 0xCCU, 0x27U, 0x08U, 0xC4U, 0x91U, 0x39U,
		0xAEU, 0x29U, 0x53U, 0x9BU, 0x4DU, 0x02U, 0xD7U, 0x5AU,
		0x10U, 0x81U, 0x5FU, 0x1FU, 0x7CU, 0xACU, 0x8AU, 0x73U,
		0x0DU, 0x33U, 0x3CU, 0xF0U, 0x8FU, 0x07U, 0x24U, 0xFCU,
		0x32U, 0xA8U, 0x8DU, 0x86U, 0x78U, 0x77U, 0xFCU, 0x47U,
		0xF9U, 0x83U, 0x0AU, 0xDDU, 0x3DU, 0x37U, 0xFDU, 0x1AU,
		0x1AU, 0x94U, 0x49U, 0x5FU, 0xBAU, 0xABU, 0x8DU, 0x95U,
		0x33U, 0xE6U, 0x73U, 0xF2U, 0x92U, 0xFBU, 0xDFU, 0xEDU,
		0x4DU, 0x5CU, 0x28U, 0x22U, 0xB1U, 0xB8U, 0xD3U, 0x15U,
		0x0AU, 0xF4U, 0xE8U, 0xF4U, 0xE0U, 0x8AU, 0x6AU, 0x55U,
		0xCAU, 0x70U, 0xABU, 0x86U, 0xE4U, 0x33U, 0xA3U, 0x7AU
	};
	hkds_keccak_state ctx = { 0 };
	uint8_t key[32U] = { 0U };
	uint8_t message[270U] = { 0U };
	uint8_t output[160U] = { 0U };

	for (size_t i = 0U; i < sizeof(message); ++i)
	{
		message[i] = (uint8_t)(i & 255U);
	}

	utils_memory_copy(key, message, sizeof(key));
	hkds_kmac_initialize(&ctx, hkds_keccak_rate_256, key, sizeof(key), custom, sizeof(custom) - 1U);
	hkds_kmac_update(&ctx, hkds_keccak_rate_256, message, 31U);
	hkds_kmac_update(&ctx, hkds_keccak_rate_256, message + 31U, sizeof(message) - 31U);
	hkds_kmac_finalize(&ctx, hkds_keccak_rate_256, output, sizeof(output));
	hkds_keccak_dispose(&ctx);

	return utils_memory_are_equal(output, expected, sizeof(expected));
}

#if defined(HKDS_SYSTEM_HAS_AVX2)
/**
 * @brief Compare independent SIMD lanes with scalar KMAC256 outputs.
 * @return True when each 160-byte result matches, false on the first mismatch.
 * @remarks Reentrant. Each lane uses distinct local synthetic inputs.
 */
static bool hkdstest_lanes(void)
{
	uint8_t key[8U][32U] = { 0U };
	uint8_t message[8U][270U] = { 0U };
	uint8_t custom[8U][4U] = { 0U };
	uint8_t output[8U][160U] = { 0U };
	uint8_t expected[160U] = { 0U };
#if defined(HKDS_SYSTEM_HAS_AVX512)
	const size_t lanes = 8U;
#else
	const size_t lanes = 4U;
#endif

	for (size_t i = 0U; i < lanes; ++i)
	{
		key[i][0U] = (uint8_t)(i + 1U);
		custom[i][3U] = (uint8_t)i;
		message[i][269U] = (uint8_t)(i + 7U);
	}

#if defined(HKDS_SYSTEM_HAS_AVX512)
	hkds_kmac_256x8(output[0], output[1], output[2], output[3], output[4], output[5], output[6], output[7], sizeof(output[0]),
		key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7], sizeof(key[0]),
		custom[0], custom[1], custom[2], custom[3], custom[4], custom[5], custom[6], custom[7], sizeof(custom[0]),
		message[0], message[1], message[2], message[3], message[4], message[5], message[6], message[7], sizeof(message[0]));
#else
	hkds_kmac_256x4(output[0], output[1], output[2], output[3], sizeof(output[0]),
		key[0], key[1], key[2], key[3], sizeof(key[0]), custom[0], custom[1], custom[2], custom[3], sizeof(custom[0]),
		message[0], message[1], message[2], message[3], sizeof(message[0]));
#endif

	for (size_t i = 0U; i < lanes; ++i)
	{
		hkds_kmac256_compute(expected, sizeof(expected), message[i], sizeof(message[i]), key[i], sizeof(key[i]), custom[i], sizeof(custom[i]));

		if (!utils_memory_are_equal(expected, output[i], sizeof(expected)))
		{
			printf("KMAC256 result mismatch at lane %zu.\n", i);
			return false;
		}
	}

	return true;
}
#endif

/**
 * @brief Run the named functional checks for this build in sequence.
 * @return EXIT_SUCCESS if every applicable check passes, otherwise EXIT_FAILURE.
 * @remarks Single-threaded console entry point. No input required.
 */
int main(void)
{
	size_t failed = 0U;

	puts("HKDS local primitive interoperability");

	if (hkdstest_cshake())
	{
		puts("PASS cshake");
	}
	else
	{
		puts("FAIL cshake - customization or SHAKE compatibility mismatch");
		++failed;
	}

	if (hkdstest_incremental())
	{
		puts("PASS incremental");
	}
	else
	{
		puts("FAIL incremental - OpenSSL reference mismatch");
		++failed;
	}

#if defined(HKDS_SYSTEM_HAS_AVX2)
	if (hkdstest_lanes())
	{
		puts("PASS lanes");
	}
	else
	{
		puts("FAIL lanes - SIMD result differs from scalar");
		++failed;
	}
#endif

	printf("Failed checks: %zu.\n", failed);

	return (failed == 0U) ? EXIT_SUCCESS : EXIT_FAILURE;
}

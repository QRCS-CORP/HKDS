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

#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Check fixed byte encodings and a 64-bit rotation against literal results.
 * @return True on exact agreement, false on a conversion mismatch.
 * @remarks Reentrant. All buffers are local.
 */
static bool hkdstest_encoding(void)
{
	const uint8_t be[4U] = { 1U, 2U, 3U, 4U };
	const uint8_t le[8U] = { 4U, 3U, 2U, 1U, 8U, 7U, 6U, 5U };
	uint8_t buf[8U] = { 0U };
	bool valid;

	utils_integer_be32to8(buf, 0x01020304U);
	valid = utils_memory_are_equal(buf, be, sizeof(be));
	valid = valid && utils_integer_be8to32(be) == 0x01020304U;
	utils_integer_le32to8(buf, 0x01020304U);
	valid = valid && utils_memory_are_equal(buf, le, sizeof(be));
	utils_integer_le64to8(buf, UINT64_C(0x0506070801020304));
	valid = valid && utils_memory_are_equal(buf, le, sizeof(le));
	valid = valid && utils_integer_le8to64(le) == UINT64_C(0x0506070801020304);
	valid = valid && utils_integer_rotl64(UINT64_C(0x0102030405060708), 8U) == UINT64_C(0x0203040506070801);

	return valid;
}

/**
 * @brief Verify carry propagation in both byte orders for four-byte counters.
 * @return True if both counters match the expected values, false otherwise.
 * @remarks Reentrant. No protocol state is used or retained.
 */
static bool hkdstest_carry(void)
{
	uint8_t be[4U] = { 0U, 1U, 255U, 255U };
	uint8_t le[4U] = { 255U, 255U, 1U, 0U };

	utils_integer_be8increment(be, sizeof(be));
	utils_integer_le8increment(le, sizeof(le));

	return utils_integer_be8to32(be) == 0x00020000U &&
		le[0U] == 0U && le[1U] == 0U && le[2U] == 2U && le[3U] == 0U;
}

/**
 * @brief Check copying, XOR, clearing and erasure of 129 bytes including the trailing byte.
 * @return True if each operation produces the expected bytes, false otherwise.
 * @remarks Reentrant. Checks observable outputs only. Buffers do not overlap.
 */
static bool hkdstest_memory(void)
{
	uint8_t a[129U] = { 0U };
	uint8_t b[129U] = { 0U };
	uint8_t c[129U] = { 0U };
	bool valid;

	for (size_t i = 0U; i < sizeof(a); ++i)
	{
		a[i] = (uint8_t)i;
		b[i] = (uint8_t)(255U - i);
	}

	utils_memory_copy(c, a, sizeof(c));
	valid = utils_integer_verify(c, a, sizeof(c)) == 0;
	utils_memory_xor(c, b, sizeof(c));
	utils_memory_clear(a, sizeof(a));
	utils_memory_secure_erase(b, sizeof(b));

	for (size_t i = 0U; i < sizeof(c); ++i)
	{
		valid = valid && c[i] == 255U && a[i] == 0U && b[i] == 0U;
	}

	return valid;
}

/**
 * @brief Compare equal and distinct 16-, 32- and 64-byte prefixes.
 * @return True if all comparison results match, false otherwise.
 * @remarks Reentrant. The fixtures are local 64-byte arrays.
 */
static bool hkdstest_comparison(void)
{
	uint8_t a[64U] = { 1U };
	uint8_t b[64U] = { 1U };
	bool valid;

	valid = utils_memory_are_equal_128(a, b);
	valid = valid && utils_memory_are_equal_256(a, b);
	valid = valid && utils_memory_are_equal_512(a, b);
	b[15U] = 1U;
	valid = valid && !utils_memory_are_equal_128(a, b);
	b[15U] = 0U;
	b[31U] = 1U;
	valid = valid && !utils_memory_are_equal_256(a, b);
	b[31U] = 0U;
	b[63U] = 1U;
	valid = valid && !utils_memory_are_equal_512(a, b);

	return valid;
}

/**
 * @brief Check case conversion, substring positions and hexadecimal decoding.
 * @return True when the expected text and byte values are obtained, false otherwise.
 * @remarks Reentrant with a stable C locale. Local buffers retain no external data.
 */
static bool hkdstest_text(void)
{
	char label[] = "HKDS Test";
	uint8_t bytes[4U] = { 0U };

	utils_string_to_lowercase(label);
	utils_hex_to_bin("01aB9Ef0", bytes, sizeof(bytes));

	return utils_string_size(label) == 9U && utils_find_string(label, "test") == 5 &&
		utils_string_contains(label, "hkds") && !utils_string_contains(label, "xyz") &&
		utils_integer_be8to32(bytes) == 0x01AB9EF0U;
}

/**
 * @brief Execute the five utility regression checks sequentially.
 * @return EXIT_SUCCESS on five passes, otherwise EXIT_FAILURE.
 * @remarks Single-threaded noninteractive console program. No external inputs.
 */
int main(void)
{
	size_t passed = 0U;

	puts("HKDS utility qualification");

	if (hkdstest_encoding())
	{
		puts("PASS encoding");
		++passed;
	}
	else
	{
		puts("FAIL encoding - byte representation or rotation mismatch");
	}

	if (hkdstest_carry())
	{
		puts("PASS carry");
		++passed;
	}
	else
	{
		puts("FAIL carry - counter byte order mismatch");
	}

	if (hkdstest_memory())
	{
		puts("PASS memory");
		++passed;
	}
	else
	{
		puts("FAIL memory - copy, XOR or clearing mismatch");
	}

	if (hkdstest_comparison())
	{
		puts("PASS comparison");
		++passed;
	}
	else
	{
		puts("FAIL comparison - fixed-width equality mismatch");
	}

	if (hkdstest_text())
	{
		puts("PASS text");
		++passed;
	}
	else
	{
		puts("FAIL text - text or hex conversion mismatch");
	}

	printf("Passed %zu of 5 checks.\n", passed);

	return (passed == 5U) ? EXIT_SUCCESS : EXIT_FAILURE;
}

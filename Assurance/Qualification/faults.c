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

#include "hkds_queue.h"
#include "hkds_server.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/** @brief Number of allocation requests in this single-threaded fixture. */
static size_t hkdstest_calls;
/** @brief One-based request to decline in this single-threaded fixture. */
static size_t hkdstest_decline;

/**
 * @brief Reference the production allocator through GNU ld.
 * @param align Alignment in bytes.
 * @param length Requested byte count.
 * @return Owned block for utils_memory_aligned_free or NULL on failure.
 * @remarks Called only by the single-threaded wrapper.
 */
void* __real_utils_memory_aligned_alloc(int32_t align, size_t length);

/**
 * @brief Decline a single allocation selected by the fixture.
 * @param align Alignment in bytes.
 * @param length Requested byte count.
 * @return Owned aligned block or NULL on failure.
 * @remarks Single-threaded. The queue owns successful allocations.
 */
void* __wrap_utils_memory_aligned_alloc(int32_t align, size_t length)
{
	++hkdstest_calls;

	if (hkdstest_calls == hkdstest_decline)
	{
		return NULL;
	}

	return __real_utils_memory_aligned_alloc(align, length);
}

/**
 * @brief Simulate unavailable entropy.
 * @param output Borrowed writable byte array of length bytes.
 * @param length Requested bytes.
 * @return Always false without modifying output.
 * @remarks Reentrant.
 */
static bool hkdstest_unavailable(uint8_t* output, size_t length)
{
	(void)output;
	(void)length;
	return false;
}

/**
 * @brief Check rejection and preservation of all destination fields.
 * @return True on rejection with the original key intact.
 * @remarks Local synthetic values only. Reentrant.
 */
static bool hkdstest_entropy(void)
{
	hkds_master_key key = { { 1U }, { 2U }, { 3U } };
	const hkds_master_key before = key;
	const uint8_t kid[HKDS_KID_SIZE] = { 4U };

	return !hkds_server_generate_mdk(hkdstest_unavailable, &key, kid) &&
		utils_memory_are_equal(key.bdk, before.bdk, sizeof(key.bdk)) &&
		utils_memory_are_equal(key.stk, before.stk, sizeof(key.stk)) &&
		utils_memory_are_equal(key.kid, before.kid, sizeof(key.kid));
}

/**
 * @brief Check initialization when the outer queue allocation is declined.
 * @return True if no backing storage or active elements are reported.
 * @remarks Single-threaded. A successful unexpected allocation is released.
 */
static bool hkdstest_outer(void)
{
	hkds_message_queue_state q = { 0 };
	uint8_t tag[8U] = { 0U };
	bool valid;

	hkdstest_calls = 0U;
	hkdstest_decline = 1U;
	hkds_message_queue_initialize(&q, 8U, 64U, tag);
	valid = hkdstest_calls == 1U && q.state.queue == NULL && q.state.depth == 0U && q.state.count == 0U;

	if (q.state.queue != NULL)
	{
		hkds_message_queue_destroy(&q);
	}

	return valid;
}

/**
 * @brief Check disposal of a partially allocated queue without using it.
 * @return True if the selected slot alone is absent and teardown resets dimensions.
 * @remarks Single-threaded. The queue owns all successful allocations.
 */
static bool hkdstest_partial(void)
{
	hkds_message_queue_state q = { 0 };
	uint8_t tag[8U] = { 0U };
	bool valid = false;

	hkdstest_calls = 0U;
	hkdstest_decline = 4U;
	hkds_message_queue_initialize(&q, 8U, 64U, tag);

	if (q.state.queue != NULL)
	{
		valid = hkdstest_calls == 9U && q.state.depth == 8U;

		for (size_t i = 0U; i < 8U; ++i)
		{
			valid = valid && ((q.state.queue[i] == NULL) == (i == 2U));
		}

		hkds_message_queue_destroy(&q);
		valid = valid && q.state.depth == 0U && q.state.width == 0U && q.state.count == 0U;
	}

	return valid;
}

/**
 * @brief Run the three failure contract checks sequentially.
 * @return EXIT_SUCCESS if all checks pass, otherwise EXIT_FAILURE.
 * @remarks Single-threaded CI entry point.
 */
int main(void)
{
	bool entropy;
	bool outer;
	bool partial;

	puts("HKDS public failure contracts");
	entropy = hkdstest_entropy();
	puts(entropy ? "PASS entropy preservation" : "FAIL entropy rejection or key preservation");
	outer = hkdstest_outer();
	puts(outer ? "PASS allocation decline" : "FAIL outer allocation state");
	partial = hkdstest_partial();
	puts(partial ? "PASS partial disposal" : "FAIL partial slot or disposal state");
	printf("Passed %d of 3 checks.\n", (int)entropy + (int)outer + (int)partial);
	return entropy && outer && partial ? EXIT_SUCCESS : EXIT_FAILURE;
}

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
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

/** @brief Process-local application mutex protecting every queue access. */
static pthread_mutex_t hkdstest_lock = PTHREAD_MUTEX_INITIALIZER;
/** @brief Queue owned by main until the worker joins. */
static hkds_message_queue_state hkdstest_shared;

/**
 * @brief Exchange tagged records under the application mutex.
 * @param marker First payload byte identifying this participant.
 * @return True on matching markers and sequence bytes, false on data or count mismatch.
 * @remarks Thread-safe after initialization. Lock errors terminate the process.
 */
static bool hkdstest_exchange(uint8_t marker)
{
	uint8_t input[64U] = { 0U };
	uint8_t output[64U] = { 0U };
	bool valid = true;

	input[0U] = marker;

	for (size_t i = 0U; i < 4096U; ++i)
	{
		input[1U] = (uint8_t)(i & 255U);

		if (pthread_mutex_lock(&hkdstest_lock) != 0)
		{
			fputs("FAIL mutex acquisition\n", stderr);
			exit(EXIT_FAILURE);
		}

		hkds_message_queue_push(&hkdstest_shared, input, sizeof(input));
		valid = valid && hkds_message_queue_count(&hkdstest_shared) == 1U;
		hkds_message_queue_pop(&hkdstest_shared, output, sizeof(output));
		valid = valid && output[0U] == marker && output[1U] == input[1U] && hkds_message_queue_empty(&hkdstest_shared);

		if (pthread_mutex_unlock(&hkdstest_lock) != 0)
		{
			fputs("FAIL mutex release\n", stderr);
			exit(EXIT_FAILURE);
		}
	}

	return valid;
}

/**
 * @brief Run the second participant.
 * @param result Borrowed pointer to one bool, read by main only after join.
 * @return NULL. The output flag records success or failure.
 * @remarks Queue access is serialized by hkdstest_lock.
 */
static void* hkdstest_worker(void* result)
{
	*(bool*)result = hkdstest_exchange(2U);
	return NULL;
}

/**
 * @brief Exercise two participants and destroy the queue after join.
 * @return True if both finish with matching records and clean teardown.
 * @remarks Called once by main. Only the worker shares the queue.
 */
static bool hkdstest_synchronized(void)
{
	pthread_t worker;
	uint8_t tag[8U] = { 0U };
	bool other = false;
	bool valid = false;

	hkds_message_queue_initialize(&hkdstest_shared, 8U, 64U, tag);

	if (hkdstest_shared.state.queue != NULL)
	{
		valid = true;

		for (size_t i = 0U; i < 8U; ++i)
		{
			valid = valid && hkdstest_shared.state.queue[i] != NULL;
		}

		if (valid && pthread_create(&worker, NULL, hkdstest_worker, &other) == 0)
		{
			valid = hkdstest_exchange(1U);

			if (pthread_join(worker, NULL) != 0)
			{
				fputs("FAIL worker join\n", stderr);
				exit(EXIT_FAILURE);
			}
		}

		hkds_message_queue_destroy(&hkdstest_shared);
	}

	return pthread_mutex_destroy(&hkdstest_lock) == 0 && valid && other;
}

/**
 * @brief Run the synchronized ownership check.
 * @return EXIT_SUCCESS on complete exchanges or EXIT_FAILURE on failure.
 * @remarks Process entry point. Starts one joined worker.
 */
int main(void)
{
	bool valid;

	puts("HKDS synchronized queue ownership");
	valid = hkdstest_synchronized();
	puts(valid ? "PASS synchronized ownership" : "FAIL participant startup, exchange or teardown");
	printf("Passed %d of 1 checks.\n", (int)valid);
	return valid ? EXIT_SUCCESS : EXIT_FAILURE;
}

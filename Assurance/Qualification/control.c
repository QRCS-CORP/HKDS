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

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/** @brief Process-local mutex serializing the synthetic counter. */
static pthread_mutex_t hkdstest_guard = PTHREAD_MUTEX_INITIALIZER;
/** @brief Counter shared by two participants under hkdstest_guard. */
static uint32_t hkdstest_count;

/**
 * @brief Increment the synthetic counter under mutual exclusion.
 * @param unused Unused callback context. Pass NULL.
 * @return NULL after all increments. Terminates on synchronization failure.
 * @remarks Both participants use the same lock. No ownership transfer.
 */
static void* hkdstest_increment(void* unused)
{
	(void)unused;

	for (size_t i = 0U; i < 4096U; ++i)
	{
		if (pthread_mutex_lock(&hkdstest_guard) != 0)
		{
			fputs("FAIL control lock\n", stderr);
			exit(EXIT_FAILURE);
		}

		++hkdstest_count;

		if (pthread_mutex_unlock(&hkdstest_guard) != 0)
		{
			fputs("FAIL control unlock\n", stderr);
			exit(EXIT_FAILURE);
		}
	}

	return NULL;
}

/**
 * @brief Verify the synchronized clean control independently of HKDS.
 * @return EXIT_SUCCESS on exact count and teardown, otherwise EXIT_FAILURE.
 * @remarks Main reads shared state only after joining the worker.
 */
int main(void)
{
	pthread_t worker;

	if (pthread_create(&worker, NULL, hkdstest_increment, NULL) != 0)
	{
		fputs("FAIL control startup\n", stderr);
		return EXIT_FAILURE;
	}

	(void)hkdstest_increment(NULL);

	if (pthread_join(worker, NULL) != 0 || pthread_mutex_destroy(&hkdstest_guard) != 0 || hkdstest_count != 8192U)
	{
		fputs("FAIL control synchronization or count\n", stderr);
		return EXIT_FAILURE;
	}

	puts("PASS synchronized control");
	return EXIT_SUCCESS;
}

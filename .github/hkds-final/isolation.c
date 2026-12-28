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

#include "hkds_server.h"
#include <omp.h>
#include <stdio.h>
#include <string.h>

/**
 * \brief Compare two disjoint device batches with local scalar references after a lane rotation.
 * \details Uses only synthetic data. Each OpenMP worker owns its output group. The caller
 * owns all arrays through both barriers. Requires the default profile and four workers.
 * \return True for an exact match in every lane. Prints the failing batch and lane on error.
 */
static bool hkds_final_isolation_test(void)
{
	hkds_master_key roots[HKDS_PARALLEL_DEPTH] = { 0 };
	hkds_server_x8_state groups[HKDS_PARALLEL_DEPTH] = { 0 };
	hkds_server_state scalar = { 0 };
	uint8_t ids[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_KSN_SIZE] = { 0 };
	uint8_t tokens[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_ETOK_SIZE] = { 0 };
	uint8_t expected[HKDS_ETOK_SIZE] = { 0 };
	int workers = 0;

#pragma omp parallel shared(workers)
	{
#pragma omp single
		{
			workers = omp_get_num_threads();
		}
	}

	if (workers != 4)
	{
		printf("Expected four workers, observed %d.\n", workers);
		return false;
	}

	for (size_t batch = 0U; batch < 2U; ++batch)
	{
		for (size_t i = 0U; i < HKDS_PARALLEL_DEPTH; ++i)
		{
			roots[i].bdk[0U] = (uint8_t)(i + 1U);
			roots[i].stk[0U] = (uint8_t)(i + 17U);

			for (size_t j = 0U; j < HKDS_CACHX8_DEPTH; ++j)
			{
				ids[i][j][0U] = (uint8_t)(i + 1U);
				ids[i][j][HKDS_DID_SIZE - 1U] = (uint8_t)(1U + batch * HKDS_CACHX8_DEPTH + ((j + batch) % HKDS_CACHX8_DEPTH));
			}
		}

		hkds_server_initialize_state_x64(groups, roots, ids);
		hkds_server_encrypt_token_x64(groups, tokens);

		for (size_t i = 0U; i < HKDS_PARALLEL_DEPTH; ++i)
		{
			for (size_t j = 0U; j < HKDS_CACHX8_DEPTH; ++j)
			{
				hkds_server_initialize_state(&scalar, &roots[i], ids[i][j]);
				hkds_server_encrypt_token(&scalar, expected);

				if (memcmp(tokens[i][j], expected, sizeof(expected)) != 0)
				{
					printf("Token mismatch at batch %zu group %zu lane %zu.\n", batch, i, j);
					return false;
				}
			}
		}
	}

	return true;
}

/**
 * \brief Run the noninteractive OpenMP qualification on one host process.
 * \return Zero on success or one on a team or output mismatch. No external buffers.
 */
int main(void)
{
	bool passed;

	puts("HKDS OpenMP qualification | SHAKE-256");
	passed = hkds_final_isolation_test();

	if (passed == true)
	{
		puts("PASS device isolation | 128 token comparisons | 4 workers");
		puts("Summary 1/1");
		return 0;
	}

	puts("FAIL device isolation");
	puts("Summary 0/1");
	return 1;
}

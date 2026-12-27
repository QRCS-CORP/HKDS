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

#include "hkds_client.h"
#include "hkds_server.h"
#include "hkds_queue.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Confirm that an invalid token tag causes rejection and output clearing.
 * @return True for the expected rejection and empty cache, false otherwise.
 * @remarks Reentrant. Uses local synthetic fixtures only.
 */
static bool hkdstest_token_status(void)
{
	hkds_client_state client = { 0 };
	hkds_server_state server = { 0 };
	hkds_master_key key = { 0 };
	const uint8_t did[HKDS_DID_SIZE] = { 1U, 0U, 0U, 0U, HKDS_AUTHENTICATION_KMAC, (uint8_t)HKDS_PROTOCOL_TYPE };
	const uint8_t zero[HKDS_STK_SIZE] = { 0U };
	uint8_t edk[HKDS_EDK_SIZE] = { 0U };
	uint8_t token[HKDS_STK_SIZE] = { 1U };
	uint8_t packet[HKDS_ETOK_SIZE] = { 0U };

	key.bdk[0U] = 7U;
	key.stk[0U] = 9U;
	hkds_server_generate_edk(key.bdk, did, edk);
	hkds_client_initialize_state(&client, edk, did);
	hkds_server_initialize_state(&server, &key, client.ksn);
	hkds_server_encrypt_token(&server, packet);
	packet[HKDS_ETOK_SIZE - 1U] ^= 1U;

	return !hkds_client_decrypt_token(&client, packet, token) &&
		utils_memory_are_equal(token, zero, sizeof(token)) && client.cache_empty;
}

/**
 * @brief Verify rejection of an authenticated transaction with one cache slot left.
 * @return True if the server declines the transaction, false otherwise.
 * @remarks Reentrant. All state and message buffers are local.
 */
static bool hkdstest_window(void)
{
	hkds_server_state server = { 0 };
	hkds_master_key key = { 0 };
	uint8_t ksn[HKDS_KSN_SIZE] = { 1U, 0U, 0U, 0U, HKDS_AUTHENTICATION_KMAC, (uint8_t)HKDS_PROTOCOL_TYPE };
	uint8_t cipher[HKDS_MESSAGE_SIZE + HKDS_TAG_SIZE] = { 0U };
	uint8_t plain[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t data[4U] = { 1U };

	utils_integer_be32to8(ksn + HKDS_DID_SIZE, HKDS_CACHE_SIZE - 1U);
	hkds_server_initialize_state(&server, &key, ksn);

	return !hkds_server_decrypt_verify_message(&server, cipher, data, sizeof(data), plain);
}

/**
 * @brief Confirm the documented x8 associated-data size limit across every lane.
 * @return True if all eight status values are cleared for an unsupported length.
 * @remarks Reentrant. Uses local state and fixed-width arrays matching the API.
 */
static bool hkdstest_batch_status(void)
{
	hkds_server_x8_state server = { 0 };
	hkds_master_key key = { 0 };
	const uint8_t ksn[HKDS_CACHX8_DEPTH][HKDS_KSN_SIZE] = { 0U };
	const uint8_t cipher[HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE + HKDS_TAG_SIZE] = { 0U };
	const uint8_t data[HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t plain[HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE] = { 0U };
	bool status[HKDS_CACHX8_DEPTH];

	for (size_t i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
	{
		status[i] = true;
	}

	hkds_server_initialize_state_x8(&server, &key, ksn);
	hkds_server_decrypt_verify_message_x8(&server, cipher, data, HKDS_MESSAGE_SIZE + 1U, plain, status);

	for (size_t i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
	{
		if (status[i])
		{
			printf("Unexpected success in lane %zu.\n", i);
			return false;
		}
	}

	return true;
}

/**
 * @brief Check queue capacity, partial batch handling, FIFO order and empty reads.
 * @return True if queue counts and output bytes match, false on mismatch or allocation failure.
 * @remarks Reentrant. The local queue owns its allocations until destruction.
 */
static bool hkdstest_capacity(void)
{
	hkds_message_queue_state queue = { 0 };
	uint8_t tag[8U] = { 1U };
	uint8_t input[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t output[HKDS_MESSAGE_SIZE] = { 91U };
	uint8_t batch[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE] = { 0U };
	bool valid;

	hkds_message_queue_initialize(&queue, HKDS_CACHX8_DEPTH, sizeof(input), tag);
	valid = queue.state.queue != NULL;

	if (valid)
	{
		for (size_t i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
		{
			valid = valid && queue.state.queue[i] != NULL;
		}

		if (valid)
		{
			hkds_message_queue_pop(&queue, output, sizeof(output));
			valid = output[0U] == 91U;
			hkds_message_queue_push(&queue, input, sizeof(input));
			valid = valid && hkds_message_queue_extract_block_x8(&queue, batch[0U]) == 0U;
			valid = valid && hkds_message_queue_extract_block_x64(&queue, batch) == 0U;
			valid = valid && hkds_message_queue_extract_stream(&queue, (uint8_t*)&batch, 2U) == 0U;
			valid = valid && hkds_message_queue_count(&queue) == 1U;

			for (size_t i = 1U; i <= HKDS_CACHX8_DEPTH; ++i)
			{
				input[0U] = (uint8_t)i;
				hkds_message_queue_push(&queue, input, sizeof(input));
			}

			valid = valid && hkds_message_queue_count(&queue) == HKDS_CACHX8_DEPTH;

			for (size_t i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
			{
				hkds_message_queue_pop(&queue, output, sizeof(output));
				valid = valid && output[0U] == (uint8_t)i;
			}

			valid = valid && hkds_message_queue_empty(&queue);
		}

		hkds_message_queue_destroy(&queue);
	}

	return valid;
}

/**
 * @brief Execute the four contract checks sequentially without user input.
 * @return EXIT_SUCCESS for four passes and EXIT_FAILURE otherwise.
 * @remarks Single-threaded entry point. No external state is retained.
 */
int main(void)
{
	size_t passed = 0U;

	puts("HKDS contract checks");

	if (hkdstest_token_status())
	{
		puts("PASS token_status");
		++passed;
	}
	else
	{
		puts("FAIL token_status - token rejection or clearing mismatch");
	}

	if (hkdstest_window())
	{
		puts("PASS window");
		++passed;
	}
	else
	{
		puts("FAIL window - cache window rejection mismatch");
	}

	if (hkdstest_batch_status())
	{
		puts("PASS batch_status");
		++passed;
	}
	else
	{
		puts("FAIL batch_status - lane status mismatch");
	}

	if (hkdstest_capacity())
	{
		puts("PASS capacity");
		++passed;
	}
	else
	{
		puts("FAIL capacity - queue capacity or FIFO mismatch");
	}

	printf("Passed %zu of 4 checks.\n", passed);

	return (passed == 4U) ? EXIT_SUCCESS : EXIT_FAILURE;
}

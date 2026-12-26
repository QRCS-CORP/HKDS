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
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * @brief Initialize a synthetic device at the requested transaction counter.
 * @param client Borrowed output state for one device.
 * @param server Borrowed output state for this transaction.
 * @param key Caller-owned test key that must outlive the server state.
 * @param counter Initial 32-bit transaction counter.
 * @param mode Device authentication designator.
 * @return True when the token is accepted and the cache is ready, false otherwise.
 * @remarks Reentrant for independent states. The caller owns all output storage.
 */
static bool hkdstest_prepare(hkds_client_state* client, hkds_server_state* server,
	hkds_master_key* key, uint32_t counter, uint8_t mode)
{
	const uint8_t did[HKDS_DID_SIZE] = { 1U, 0U, 0U, 0U, mode, (uint8_t)HKDS_PROTOCOL_TYPE, 1U };
	uint8_t edk[HKDS_EDK_SIZE] = { 0U };
	uint8_t packet[HKDS_ETOK_SIZE] = { 0U };
	uint8_t token[HKDS_STK_SIZE] = { 0U };
	bool valid;

	key->bdk[0U] = 1U;
	key->stk[0U] = 2U;
	key->kid[0U] = 1U;
	hkds_server_generate_edk(key->bdk, did, edk);
	hkds_client_initialize_state(client, edk, did);
	utils_integer_be32to8(client->ksn + HKDS_DID_SIZE, counter);
	hkds_server_initialize_state(server, key, client->ksn);
	hkds_server_encrypt_token(server, packet);
	valid = hkds_client_decrypt_token(client, packet, token);

	if (valid)
	{
		hkds_client_generate_cache(client, token);
		valid = !client->cache_empty && !hkds_client_is_exhausted(client);
	}

	return valid;
}

/**
 * @brief Check the last single-block transaction and the exhaustion indicator.
 * @return True for a correct round trip, a stable final counter and a closed cache.
 * @remarks Local synthetic state only. Reentrant.
 */
static bool hkdstest_final_counter(void)
{
	hkds_client_state client = { 0 };
	hkds_server_state server = { 0 };
	hkds_master_key key = { 0 };
	uint8_t message[HKDS_MESSAGE_SIZE] = { 17U };
	uint8_t cipher[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t plain[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t token[HKDS_STK_SIZE] = { 3U };
	bool valid;

	valid = hkdstest_prepare(&client, &server, &key, UINT32_MAX, HKDS_AUTHENTICATION_NONE);

	if (valid && hkds_client_encrypt_message(&client, message, cipher))
	{
		hkds_server_decrypt_message(&server, cipher, plain);
		valid = utils_memory_are_equal(message, plain, sizeof(plain));
		valid = valid && client.cache_empty && hkds_client_is_exhausted(&client);
		hkds_client_generate_cache(&client, token);
		valid = valid && client.cache_empty && !hkds_client_encrypt_message(&client, message, cipher);
		valid = valid && utils_integer_be8to32(client.ksn + HKDS_DID_SIZE) == UINT32_MAX;
	}
	else
	{
		valid = false;
	}

	return valid;
}

/**
 * @brief Verify authenticated completion of one epoch and token renewal in the next.
 * @return True if both messages round trip with the expected cache and counter states.
 * @remarks All fixtures are local. Reentrant.
 */
static bool hkdstest_epoch(void)
{
	hkds_client_state client = { 0 };
	hkds_server_state server = { 0 };
	hkds_master_key key = { 0 };
	uint8_t message[HKDS_MESSAGE_SIZE] = { 27U };
	uint8_t cipher[HKDS_MESSAGE_SIZE + HKDS_TAG_SIZE] = { 0U };
	uint8_t plain[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t data[4U] = { 2U, 3U, 4U, 5U };
	uint8_t packet[HKDS_ETOK_SIZE] = { 0U };
	uint8_t token[HKDS_STK_SIZE] = { 0U };
	bool valid;

	valid = hkdstest_prepare(&client, &server, &key, HKDS_CACHE_SIZE - 2U, HKDS_AUTHENTICATION_KMAC);
	valid = valid && hkds_client_encrypt_authenticate_message(&client, message, data, sizeof(data), cipher);
	valid = valid && hkds_server_decrypt_verify_message(&server, cipher, data, sizeof(data), plain);
	valid = valid && utils_memory_are_equal(message, plain, sizeof(plain));
	valid = valid && client.cache_empty && !hkds_client_is_exhausted(&client);
	valid = valid && utils_integer_be8to32(client.ksn + HKDS_DID_SIZE) == HKDS_CACHE_SIZE;

	if (valid)
	{
		hkds_server_initialize_state(&server, &key, client.ksn);
		hkds_server_encrypt_token(&server, packet);
		valid = hkds_client_decrypt_token(&client, packet, token);
	}

	if (valid)
	{
		hkds_client_generate_cache(&client, token);
		message[0U] = 28U;
		valid = hkds_client_encrypt_authenticate_message(&client, message, data, sizeof(data), cipher);
		valid = valid && hkds_server_decrypt_verify_message(&server, cipher, data, sizeof(data), plain);
		valid = valid && utils_memory_are_equal(message, plain, sizeof(plain));
		valid = valid && utils_integer_be8to32(client.ksn + HKDS_DID_SIZE) == HKDS_CACHE_SIZE + 2U;
	}

	return valid;
}

/**
 * @brief Compare 64 device keys from the OpenMP API with scalar derivations.
 * @return True if every lane agrees, false on the first mismatch.
 * @remarks Uses independent local storage. The library controls worker threads.
 */
static bool hkdstest_device_batch(void)
{
	hkds_server_x8_state server[HKDS_PARALLEL_DEPTH] = { 0 };
	hkds_master_key keys[HKDS_PARALLEL_DEPTH] = { 0 };
	uint8_t did[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_DID_SIZE] = { 0U };
	uint8_t ksn[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_KSN_SIZE] = { 0U };
	uint8_t edk[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_EDK_SIZE] = { 0U };
	uint8_t expected[HKDS_EDK_SIZE] = { 0U };

	for (size_t i = 0U; i < HKDS_PARALLEL_DEPTH; ++i)
	{
		keys[i].bdk[0U] = (uint8_t)(i + 1U);
		keys[i].kid[0U] = (uint8_t)(i + 1U);

		for (size_t j = 0U; j < HKDS_CACHX8_DEPTH; ++j)
		{
			did[i][j][0U] = keys[i].kid[0U];
			did[i][j][4U] = HKDS_AUTHENTICATION_KMAC;
			did[i][j][5U] = (uint8_t)HKDS_PROTOCOL_TYPE;
			did[i][j][HKDS_DID_SIZE - 1U] = (uint8_t)(j + 1U);
			utils_memory_copy(ksn[i][j], did[i][j], HKDS_DID_SIZE);
		}
	}

	hkds_server_initialize_state_x64(server, keys, (const uint8_t (*)[HKDS_CACHX8_DEPTH][HKDS_KSN_SIZE])ksn);
	hkds_server_generate_edk_x64(server, did, edk);

	for (size_t i = 0U; i < HKDS_PARALLEL_DEPTH; ++i)
	{
		for (size_t j = 0U; j < HKDS_CACHX8_DEPTH; ++j)
		{
			hkds_server_generate_edk(keys[i].bdk, did[i][j], expected);

			if (!utils_memory_are_equal(edk[i][j], expected, sizeof(expected)))
			{
				printf("Device batch mismatch at group %zu lane %zu.\n", i, j);
				return false;
			}
		}
	}

	return true;
}

/**
 * @brief Run three named lifecycle tests without interactive input.
 * @return EXIT_SUCCESS if all pass, otherwise EXIT_FAILURE.
 * @remarks Sequential console entry point. No external credentials are used.
 */
int main(void)
{
	size_t passed = 0U;

	puts("HKDS lifecycle qualification");

	if (hkdstest_final_counter())
	{
		puts("PASS final_counter");
		++passed;
	}
	else
	{
		puts("FAIL final_counter - terminal transaction or exhaustion state mismatch");
	}

	if (hkdstest_epoch())
	{
		puts("PASS epoch");
		++passed;
	}
	else
	{
		puts("FAIL epoch - authenticated transition or token renewal mismatch");
	}

	if (hkdstest_device_batch())
	{
		puts("PASS device_batch");
		++passed;
	}
	else
	{
		puts("FAIL device_batch - parallel and scalar derivations differ");
	}

	printf("Passed %zu of 3 checks.\n", passed);

	return (passed == 3U) ? EXIT_SUCCESS : EXIT_FAILURE;
}

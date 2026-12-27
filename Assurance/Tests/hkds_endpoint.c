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
#include "hkds_factory.h"
#include "hkds_server.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/** @brief Synthetic initial serial number for the local wire fixture. */
static const uint8_t hkdstest_ksn[HKDS_KSN_SIZE] = { 1U, 0U, 0U, 0U, HKDS_AUTHENTICATION_KMAC, (uint8_t)HKDS_PROTOCOL_TYPE, 1U };
/** @brief Synthetic transaction payload shared by the two process roles. */
static const uint8_t hkdstest_payload[HKDS_MESSAGE_SIZE] = { 3U, 7U, 9U, 11U, 13U, 17U };
/** @brief Fixed associated data for the authenticated exchange. */
static const uint8_t hkdstest_context[4U] = { 5U, 4U, 3U, 2U };

/**
 * @brief Emit one serialized token response to standard output.
 * @param key Borrowed synthetic master key, valid for this call only.
 * @return True when the entire packet is written, false on an I/O error.
 * @remarks Single-process fixture with exclusive access to standard output.
 */
static bool hkdstest_issue(hkds_master_key* key)
{
	hkds_server_state server = { 0 };
	hkds_server_token_response response;
	uint8_t token[HKDS_ETOK_SIZE] = { 0U };
	uint8_t wire[HKDS_SERVER_TOKEN_RESPONSE_SIZE] = { 0U };

	hkds_server_initialize_state(&server, key, hkdstest_ksn);
	hkds_server_encrypt_token(&server, token);
	response = hkds_factory_create_server_token_reponse(token);
	hkds_factory_serialize_server_token(wire, &response);

	return fwrite(wire, 1U, sizeof(wire), stdout) == sizeof(wire);
}

/**
 * @brief Read one token response and emit one authenticated message request.
 * @param edk Borrowed HKDS_EDK_SIZE-byte embedded device key.
 * @return False on I/O, token or encryption failure, true on successful output.
 * @remarks Requires exclusive access to standard input and output.
 */
static bool hkdstest_send(const uint8_t* edk)
{
	hkds_client_state client = { 0 };
	hkds_client_message_request request;
	hkds_server_token_response response;
	uint8_t input[HKDS_SERVER_TOKEN_RESPONSE_SIZE] = { 0U };
	uint8_t output[HKDS_CLIENT_MESSAGE_REQUEST_SIZE] = { 0U };
	uint8_t token[HKDS_STK_SIZE] = { 0U };
	uint8_t cipher[HKDS_MESSAGE_SIZE + HKDS_TAG_SIZE] = { 0U };

	if (fread(input, 1U, sizeof(input), stdin) != sizeof(input))
	{
		return false;
	}

	response = hkds_factory_extract_server_token(input);
	hkds_client_initialize_state(&client, edk, hkdstest_ksn);

	if (!hkds_client_decrypt_token(&client, response.etok, token))
	{
		return false;
	}

	hkds_client_generate_cache(&client, token);

	if (!hkds_client_encrypt_authenticate_message(&client, hkdstest_payload, hkdstest_context, sizeof(hkdstest_context), cipher))
	{
		return false;
	}

	request = hkds_factory_create_client_message_request(cipher, hkdstest_ksn, cipher + HKDS_MESSAGE_SIZE);
	hkds_factory_serialize_client_message(output, &request);

	return fwrite(output, 1U, sizeof(output), stdout) == sizeof(output);
}

/**
 * @brief Authenticate one serialized request and compare the recovered payload.
 * @param key Borrowed synthetic master key retained only for this call.
 * @return True on exact agreement, false on input, identity, tag or payload failure.
 * @remarks Requires exclusive access to standard input.
 */
static bool hkdstest_receive(hkds_master_key* key)
{
	hkds_server_state server = { 0 };
	hkds_client_message_request request;
	uint8_t wire[HKDS_CLIENT_MESSAGE_REQUEST_SIZE] = { 0U };
	uint8_t cipher[HKDS_MESSAGE_SIZE + HKDS_TAG_SIZE] = { 0U };
	uint8_t plain[HKDS_MESSAGE_SIZE] = { 0U };

	if (fread(wire, 1U, sizeof(wire), stdin) != sizeof(wire))
	{
		return false;
	}

	request = hkds_factory_extract_client_message(wire);

	if (!utils_memory_are_equal(request.ksn, hkdstest_ksn, HKDS_KSN_SIZE))
	{
		return false;
	}

	utils_memory_copy(cipher, request.message, HKDS_MESSAGE_SIZE);
	utils_memory_copy(cipher + HKDS_MESSAGE_SIZE, request.tag, HKDS_TAG_SIZE);
	hkds_server_initialize_state(&server, key, request.ksn);

	return hkds_server_decrypt_verify_message(&server, cipher, hkdstest_context, sizeof(hkdstest_context), plain) &&
		utils_memory_are_equal(plain, hkdstest_payload, sizeof(plain));
}

/**
 * @brief Select one endpoint operation for a synthetic exchange.
 * @param argc Argument count, including the executable name.
 * @param argv Borrowed arguments. The second string selects issue, send or receive.
 * @return EXIT_SUCCESS for a completed operation and EXIT_FAILURE on any error.
 * @remarks Single-threaded binary pipe fixture. Status messages go to standard error.
 */
int main(int argc, char** argv)
{
	hkds_master_key key = { 0 };
	uint8_t edk[HKDS_EDK_SIZE] = { 0U };
	bool valid = false;

	key.kid[0U] = 1U;
	key.bdk[0U] = 17U;
	key.stk[0U] = 29U;

	if (argc != 2)
	{
		fputs("Expected one endpoint role.\n", stderr);
		return EXIT_FAILURE;
	}

	if (strcmp(argv[1], "issue") == 0)
	{
		valid = hkdstest_issue(&key);
	}
	else if (strcmp(argv[1], "send") == 0)
	{
		hkds_server_generate_edk(key.bdk, hkdstest_ksn, edk);
		valid = hkdstest_send(edk);
	}
	else if (strcmp(argv[1], "receive") == 0)
	{
		valid = hkdstest_receive(&key);
	}

	fprintf(stderr, "%s endpoint %s\n", valid ? "PASS" : "FAIL", argv[1]);

	return valid ? EXIT_SUCCESS : EXIT_FAILURE;
}

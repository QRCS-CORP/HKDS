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

#include "hkds_factory.h"
#include "hkds_queue.h"
#include "utils.h"
#include <stdio.h>
#include <stdlib.h>

/**
 * \brief Check the four encoded header fields against the packet contract.
 * \param wire Borrowed packet with at least HKDS_HEADER_SIZE readable bytes.
 * \param type Expected packet type.
 * \param sequence Expected one-byte sequence or error code.
 * \param size Expected wire size in bytes.
 * \return True if the encoded bytes and each header accessor agree.
 * \remarks Reentrant. No storage is retained.
 */
static bool hkdstest_header(const uint8_t* wire, hkds_packet_type type, uint8_t sequence, size_t size)
{
	hkds_packet_header header = hkds_factory_extract_packet_header(wire);
	uint8_t bytes[HKDS_HEADER_SIZE] = { 0U };

	hkds_factory_serialize_packet_header(bytes, &header);

	return utils_memory_are_equal(bytes, wire, sizeof(bytes)) &&
		wire[0U] == (uint8_t)type && wire[1U] == (uint8_t)HKDS_PROTOCOL_TYPE &&
		wire[2U] == sequence && wire[3U] == size &&
		hkds_factory_extract_packet_type(wire) == type &&
		hkds_factory_extract_protocol_id(wire) == HKDS_PROTOCOL_TYPE &&
		hkds_factory_extract_packet_sequence(wire) == sequence &&
		hkds_factory_extract_packet_size(wire) == size;
}

/**
 * @brief Verify client message wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_client_message(void)
{
	uint8_t wire[HKDS_CLIENT_MESSAGE_REQUEST_SIZE] = { 0U };
	uint8_t ksn[HKDS_KSN_SIZE] = { 1U, 0xA5U, [HKDS_KSN_SIZE - 1U] = 0x5AU };
	uint8_t message[HKDS_MESSAGE_SIZE] = { 2U, 0xA5U, [HKDS_MESSAGE_SIZE - 1U] = 0x5AU };
	uint8_t tag[HKDS_TAG_SIZE] = { 3U, 0xA5U, [HKDS_TAG_SIZE - 1U] = 0x5AU };
	hkds_client_message_request packet = hkds_factory_create_client_message_request(message, ksn, tag);
	hkds_client_message_request decoded;

	hkds_factory_serialize_client_message(wire, &packet);
	decoded = hkds_factory_extract_client_message(wire);
	uint8_t zero[HKDS_TAG_SIZE] = { 0U };
	hkds_client_message_request plain = hkds_factory_create_client_message_request(message, ksn, NULL);

	return hkdstest_header(wire, packet_message_request, 1U, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, ksn, sizeof(ksn)) &&
		utils_memory_are_equal(decoded.ksn, ksn, sizeof(ksn)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE + sizeof(ksn), message, sizeof(message)) &&
		utils_memory_are_equal(decoded.message, message, sizeof(message)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE + sizeof(ksn) + sizeof(message), tag, sizeof(tag)) &&
		utils_memory_are_equal(decoded.tag, tag, sizeof(tag)) &&
		utils_memory_are_equal(plain.tag, zero, sizeof(zero));
}

/**
 * @brief Verify client token wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_client_token(void)
{
	uint8_t wire[HKDS_CLIENT_TOKEN_REQUEST_SIZE] = { 0U };
	uint8_t ksn[HKDS_KSN_SIZE] = { 1U, 0xA5U, [HKDS_KSN_SIZE - 1U] = 0x5AU };
	hkds_client_token_request packet = hkds_factory_create_client_token_request(ksn);
	hkds_client_token_request decoded;

	hkds_factory_serialize_client_token(wire, &packet);
	decoded = hkds_factory_extract_client_token(wire);

	return hkdstest_header(wire, packet_token_request, 1U, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, ksn, sizeof(ksn)) &&
		utils_memory_are_equal(decoded.ksn, ksn, sizeof(ksn));
}

/**
 * @brief Verify server message wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_server_message(void)
{
	uint8_t wire[HKDS_SERVER_MESSAGE_RESPONSE_SIZE] = { 0U };
	uint8_t message[HKDS_MESSAGE_SIZE] = { 1U, 0xA5U, [HKDS_MESSAGE_SIZE - 1U] = 0x5AU };
	hkds_server_message_response packet = hkds_factory_create_server_message_response(message);
	hkds_server_message_response decoded;

	hkds_factory_serialize_server_message(wire, &packet);
	decoded = hkds_factory_extract_server_message(wire);

	return hkdstest_header(wire, packet_message_response, 2U, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, message, sizeof(message)) &&
		utils_memory_are_equal(decoded.message, message, sizeof(message));
}

/**
 * @brief Verify server token wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_server_token(void)
{
	uint8_t wire[HKDS_SERVER_TOKEN_RESPONSE_SIZE] = { 0U };
	uint8_t etok[HKDS_ETOK_SIZE] = { 1U, 0xA5U, [HKDS_ETOK_SIZE - 1U] = 0x5AU };
	hkds_server_token_response packet = hkds_factory_create_server_token_reponse(etok);
	hkds_server_token_response decoded;

	hkds_factory_serialize_server_token(wire, &packet);
	decoded = hkds_factory_extract_server_token(wire);

	return hkdstest_header(wire, packet_token_response, 2U, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, etok, sizeof(etok)) &&
		utils_memory_are_equal(decoded.etok, etok, sizeof(etok));
}

/**
 * @brief Verify administrative message wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_administrative_message(void)
{
	uint8_t wire[HKDS_ADMIN_MESSAGE_SIZE] = { 0U };
	uint8_t message[HKDS_ADMIN_SIZE] = { 0U, (uint8_t)message_diagnostic };
	hkds_administrative_message packet = hkds_factory_create_administrative_message_type(message_diagnostic);
	hkds_administrative_message decoded;

	hkds_factory_serialize_administrative_message(wire, &packet);
	decoded = hkds_factory_extract_administrative_message(wire);

	return hkdstest_header(wire, packet_administrative_message, 1U, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, message, sizeof(message)) &&
		utils_memory_are_equal(decoded.message, message, sizeof(message)) &&
		hkds_factory_decode_administrative_message(decoded.message) == message_diagnostic;
}

/**
 * @brief Verify error message wire format.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_error_message(void)
{
	uint8_t wire[HKDS_ERROR_MESSAGE_SIZE] = { 0U };
	uint8_t message[HKDS_ERROR_SIZE] = { 1U, 0xA5U, [HKDS_ERROR_SIZE - 1U] = 0x5AU };
	hkds_error_message packet = hkds_factory_create_error_message(message, error_disconnected);
	hkds_error_message decoded;

	hkds_factory_serialize_error_message(wire, &packet);
	decoded = hkds_factory_extract_error_message(wire);

	return hkdstest_header(wire, packet_error_message, (uint8_t)error_disconnected, sizeof(wire)) &&
		utils_memory_are_equal(wire + HKDS_HEADER_SIZE, message, sizeof(message)) &&
		utils_memory_are_equal(decoded.message, message, sizeof(message));
}

/**
 * @brief Verify queue FIFO, flush, stream and batch ordering.
 * @return True on agreement with the expected bytes and state, false on failure.
 * @remarks Uses only local fixtures and releases owned resources before return. Reentrant.
 */
static bool hkdstest_queue(void)
{
	hkds_message_queue_state queue = { 0 };
	uint8_t tag[8U] = { 1U };
	uint8_t input[HKDS_CACHX64_SIZE][HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t block[HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t batch[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t stream[HKDS_MESSAGE_SIZE * 3U] = { 0U };
	bool valid;

	hkds_message_queue_initialize(&queue, HKDS_CACHX64_SIZE, HKDS_MESSAGE_SIZE, tag);
	valid = queue.state.queue != NULL;

	if (valid)
	{
		for (size_t i = 0U; i < HKDS_CACHX64_SIZE; ++i)
		{
			input[i][0U] = (uint8_t)(i + 1U);
			input[i][HKDS_MESSAGE_SIZE - 1U] = (uint8_t)(0xFFU - i);
			valid = valid && queue.state.queue[i] != NULL;
		}

		if (valid)
		{
			valid = hkds_message_queue_empty(&queue);

			for (size_t i = 0U; i < HKDS_CACHX64_SIZE; ++i)
			{
				hkds_message_queue_push(&queue, input[i], HKDS_MESSAGE_SIZE);
			}

			valid = valid && hkds_message_queue_full(&queue);
			valid = valid && hkds_message_queue_count(&queue) == HKDS_CACHX64_SIZE;
			valid = valid && hkds_message_queue_extract_block_x64(&queue, batch) == HKDS_CACHX64_SIZE;
			valid = valid && utils_memory_are_equal((const uint8_t*)&batch, (const uint8_t*)&input, sizeof(batch));
			valid = valid && hkds_message_queue_empty(&queue);

			for (size_t i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
			{
				hkds_message_queue_push(&queue, input[i], HKDS_MESSAGE_SIZE);
			}

			valid = valid && hkds_message_queue_extract_block_x8(&queue, block) == HKDS_CACHX8_DEPTH;
			valid = valid && utils_memory_are_equal((const uint8_t*)&block, (const uint8_t*)&input, sizeof(block));
			hkds_message_queue_push(&queue, input[0U], HKDS_MESSAGE_SIZE);
			hkds_message_queue_push(&queue, input[1U], HKDS_MESSAGE_SIZE);
			hkds_message_queue_push(&queue, input[2U], HKDS_MESSAGE_SIZE);
			valid = valid && hkds_message_queue_extract_stream(&queue, stream, 2U) == 2U;
			valid = valid && hkds_message_queue_count(&queue) == 1U;
			hkds_message_queue_flush(&queue, stream + (2U * HKDS_MESSAGE_SIZE));
			valid = valid && utils_memory_are_equal(stream, (const uint8_t*)&input, sizeof(stream));
			valid = valid && hkds_message_queue_empty(&queue);
		}

		hkds_message_queue_destroy(&queue);
		valid = valid && hkds_message_queue_count(&queue) == 0U;
	}

	return valid;
}

/**
 * @brief Execute each packet and queue check once in a noninteractive process.
 * @return EXIT_SUCCESS if every check passes, otherwise EXIT_FAILURE.
 * @remarks Single-threaded console entry point. No input or external state is required.
 */
int main(void)
{
	size_t passed = 0U;

	puts("HKDS packet and queue qualification");

	if (hkdstest_client_message())
	{
		puts("PASS client_message");
		++passed;
	}
	else
	{
		puts("FAIL client_message - client message wire format mismatch or fixture failure");
	}

	if (hkdstest_client_token())
	{
		puts("PASS client_token");
		++passed;
	}
	else
	{
		puts("FAIL client_token - client token wire format mismatch or fixture failure");
	}

	if (hkdstest_server_message())
	{
		puts("PASS server_message");
		++passed;
	}
	else
	{
		puts("FAIL server_message - server message wire format mismatch or fixture failure");
	}

	if (hkdstest_server_token())
	{
		puts("PASS server_token");
		++passed;
	}
	else
	{
		puts("FAIL server_token - server token wire format mismatch or fixture failure");
	}

	if (hkdstest_administrative_message())
	{
		puts("PASS administrative_message");
		++passed;
	}
	else
	{
		puts("FAIL administrative_message - administrative message wire format mismatch or fixture failure");
	}

	if (hkdstest_error_message())
	{
		puts("PASS error_message");
		++passed;
	}
	else
	{
		puts("FAIL error_message - error message wire format mismatch or fixture failure");
	}

	if (hkdstest_queue())
	{
		puts("PASS queue");
		++passed;
	}
	else
	{
		puts("FAIL queue - queue FIFO, flush, stream and batch ordering mismatch or fixture failure");
	}

	printf("Passed %zu of 7 checks.\n", passed);

	return (passed == 7U) ? EXIT_SUCCESS : EXIT_FAILURE;
}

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
#include "utils.h"

/* header to raw packet */

static void hkds_factory_write_header(uint8_t* output, const hkds_packet_header* header)
{
	output[0U] = (uint8_t)header->flag;
	output[1U] = (uint8_t)header->protocol;
	output[2U] = header->sequence;
	output[3U] = header->length;
}

static hkds_packet_header hkds_factory_read_header(const uint8_t* input)
{
	hkds_packet_header header = { 0U };

	header.flag = (hkds_packet_type)input[0U];
	header.protocol = (hkds_protocol_id)input[1U];
	header.sequence = input[2U];
	header.length = input[3U];

	return header;
}

void hkds_factory_serialize_packet_header(uint8_t* output, const hkds_packet_header* header)
{
	hkds_factory_write_header(output, header);
}

void hkds_factory_serialize_client_message(uint8_t* output, const hkds_client_message_request* header)
{
	size_t offset;

	hkds_factory_write_header(output, &header->header);

	offset = HKDS_HEADER_SIZE;
	utils_memory_copy(output + offset, header->ksn, sizeof(header->ksn));

	offset += sizeof(header->ksn);
	utils_memory_copy(output + offset, header->message, sizeof(header->message));

	offset += sizeof(header->message);
	utils_memory_copy(output + offset, header->tag, sizeof(header->tag));
}

void hkds_factory_serialize_client_token(uint8_t* output, const hkds_client_token_request* header)
{
	hkds_factory_write_header(output, &header->header);
	utils_memory_copy(output + HKDS_HEADER_SIZE, header->ksn, sizeof(header->ksn));
}

void hkds_factory_serialize_server_message(uint8_t* output, const hkds_server_message_response* header)
{
	hkds_factory_write_header(output, &header->header);
	utils_memory_copy(output + HKDS_HEADER_SIZE, header->message, sizeof(header->message));
}

void hkds_factory_serialize_server_token(uint8_t* output, const hkds_server_token_response* header)
{
	hkds_factory_write_header(output, &header->header);
	utils_memory_copy(output + HKDS_HEADER_SIZE, header->etok, sizeof(header->etok));
}

void hkds_factory_serialize_administrative_message(uint8_t* output, const hkds_administrative_message* header)
{
	hkds_factory_write_header(output, &header->header);
	utils_memory_copy(output + HKDS_HEADER_SIZE, header->message, sizeof(header->message));
}

void hkds_factory_encode_administrative_message(uint8_t output[HKDS_ADMIN_SIZE], hkds_message_type message)
{
	uint16_t code;

	code = (uint16_t)message;

	output[0U] = (uint8_t)(code >> 8U);
	output[1U] = (uint8_t)code;
}

hkds_message_type hkds_factory_decode_administrative_message(const uint8_t input[HKDS_ADMIN_SIZE])
{
	uint16_t code;

	code = ((uint16_t)input[0U] << 8U);
	code |= (uint16_t)input[1U];

	return (hkds_message_type)code;
}

void hkds_factory_serialize_error_message(uint8_t* output, const hkds_error_message* header)
{
	hkds_factory_write_header(output, &header->header);
	utils_memory_copy(output + HKDS_HEADER_SIZE, header->message, sizeof(header->message));
}

/* raw packet to header */

hkds_packet_header hkds_factory_extract_packet_header(const uint8_t* input)
{
	return hkds_factory_read_header(input);
}

hkds_client_message_request hkds_factory_extract_client_message(const uint8_t* input)
{
	hkds_client_message_request hdr = { 0U };
	size_t offset;

	hdr.header = hkds_factory_read_header(input);

	offset = HKDS_HEADER_SIZE;
	utils_memory_copy(hdr.ksn, input + offset, sizeof(hdr.ksn));

	offset += sizeof(hdr.ksn);
	utils_memory_copy(hdr.message, input + offset, sizeof(hdr.message));

	offset += sizeof(hdr.message);
	utils_memory_copy(hdr.tag, input + offset, sizeof(hdr.tag));

	return hdr;
}

hkds_client_token_request hkds_factory_extract_client_token(const uint8_t* input)
{
	hkds_client_token_request hdr = { 0U };

	hdr.header = hkds_factory_read_header(input);
	utils_memory_copy(hdr.ksn, input + HKDS_HEADER_SIZE, sizeof(hdr.ksn));

	return hdr;
}

hkds_server_message_response hkds_factory_extract_server_message(const uint8_t* input)
{
	hkds_server_message_response hdr = { 0U };

	hdr.header = hkds_factory_read_header(input);
	utils_memory_copy(hdr.message, input + HKDS_HEADER_SIZE, sizeof(hdr.message));

	return hdr;
}

hkds_server_token_response hkds_factory_extract_server_token(const uint8_t* input)
{
	hkds_server_token_response hdr = { 0U };

	hdr.header = hkds_factory_read_header(input);
	utils_memory_copy(hdr.etok, input + HKDS_HEADER_SIZE, sizeof(hdr.etok));

	return hdr;
}

hkds_administrative_message hkds_factory_extract_administrative_message(const uint8_t* input)
{
	hkds_administrative_message hdr = { 0U };

	hdr.header = hkds_factory_read_header(input);
	utils_memory_copy(hdr.message, input + HKDS_HEADER_SIZE, sizeof(hdr.message));

	return hdr;
}

hkds_error_message hkds_factory_extract_error_message(const uint8_t* input)
{
	hkds_error_message hdr = { 0U };

	hdr.header = hkds_factory_read_header(input);
	utils_memory_copy(hdr.message, input + HKDS_HEADER_SIZE, sizeof(hdr.message));

	return hdr;
}

/* packet construction */

hkds_client_message_request hkds_factory_create_client_message_request(const uint8_t* message, const uint8_t* ksn, const uint8_t* tag)
{
	hkds_client_message_request hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = 0x01,
		.flag = packet_message_request,
		.length = HKDS_CLIENT_MESSAGE_REQUEST_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.ksn, ksn, sizeof(hdr.ksn));
	utils_memory_copy(hdr.message, message, sizeof(hdr.message));

	if (tag != NULL)
	{
		utils_memory_copy(hdr.tag, tag, sizeof(hdr.tag));
	}

	return hdr;
}

hkds_client_token_request hkds_factory_create_client_token_request(const uint8_t* ksn)
{
	hkds_client_token_request hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = 0x01U,
		.flag = packet_token_request,
		.length = HKDS_CLIENT_TOKEN_REQUEST_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.ksn, ksn, sizeof(hdr.ksn));

	return hdr;
}

hkds_server_message_response hkds_factory_create_server_message_response(const uint8_t* message)
{
	hkds_server_message_response hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = 0x02U,
		.flag = packet_message_response,
		.length = HKDS_SERVER_MESSAGE_RESPONSE_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.message, message, sizeof(hdr.message));

	return hdr;
}

hkds_server_token_response hkds_factory_create_server_token_reponse(const uint8_t* etok)
{
	hkds_server_token_response hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = 0x02U,
		.flag = packet_token_response,
		.length = HKDS_SERVER_TOKEN_RESPONSE_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.etok, etok, sizeof(hdr.etok));

	return hdr;
}

hkds_administrative_message hkds_factory_create_administrative_message(const uint8_t* message)
{
	hkds_administrative_message hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = 0x01U,
		.flag = packet_administrative_message,
		.length = HKDS_ADMIN_MESSAGE_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.message, message, sizeof(hdr.message));

	return hdr;
}

hkds_administrative_message hkds_factory_create_administrative_message_type(hkds_message_type message)
{
	hkds_administrative_message hdr = { 0U };
	uint8_t code[HKDS_ADMIN_SIZE] = { 0U };

	hkds_factory_encode_administrative_message(code, message);

	hdr = hkds_factory_create_administrative_message(code);

	return hdr;
}

hkds_error_message hkds_factory_create_error_message(const uint8_t* message, hkds_error_type err)
{
	hkds_error_message hdr = { 0U };

	hkds_packet_header hdp =
	{
		.sequence = (uint8_t)err,
		.flag = packet_error_message,
		.length = HKDS_ERROR_MESSAGE_SIZE,
		.protocol = HKDS_PROTOCOL_TYPE
	};

	hdr.header = hdp;
	utils_memory_copy(hdr.message, message, sizeof(hdr.message));

	return hdr;
}

/* raw packet value extraction  */

hkds_packet_type hkds_factory_extract_packet_type(const uint8_t* input)
{
	hkds_packet_header hdr;

	hdr = hkds_factory_extract_packet_header(input);

	return hdr.flag;
}

hkds_protocol_id hkds_factory_extract_protocol_id(const uint8_t* input)
{
	hkds_packet_header hdr;

	hdr = hkds_factory_extract_packet_header(input);

	return hdr.protocol;
}

size_t hkds_factory_extract_packet_size(const uint8_t* input)
{
	hkds_packet_header hdr;

	hdr = hkds_factory_extract_packet_header(input);

	return (size_t)hdr.length;
}

uint8_t hkds_factory_extract_packet_sequence(const uint8_t* input)
{
	hkds_packet_header hdr;

	hdr = hkds_factory_extract_packet_header(input);

	return hdr.sequence;
}


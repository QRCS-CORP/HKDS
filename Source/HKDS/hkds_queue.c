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
#include "utils.h"

void hkds_message_queue_destroy(hkds_message_queue_state* ctx)
{
	HKDS_ASSERT(ctx != NULL);

	if (ctx != NULL)
	{
		for (size_t i = 0U; i < ctx->state.depth; ++i)
		{
			if (ctx->state.queue[i] != NULL)
			{
				utils_memory_clear(ctx->state.queue[i], ctx->state.width);
				utils_memory_aligned_free(ctx->state.queue[i]);
			}
		}

		utils_memory_aligned_free(ctx->state.queue);
		utils_memory_secure_erase((uint8_t*)ctx->state.tags, sizeof(ctx->state.tags));
		ctx->state.count = 0U;
		ctx->state.depth = 0U;
		ctx->state.position = 0U;
		ctx->state.width = 0U;
	}
}

void hkds_message_queue_flush(hkds_message_queue_state* ctx, uint8_t* output)
{
	HKDS_ASSERT(ctx != NULL);
	HKDS_ASSERT(output != NULL);

	if (ctx->state.queue != NULL)
	{
		for (size_t i = 0U; i < ctx->state.position; ++i)
		{
			if (ctx->state.queue[i] != NULL)
			{
				utils_memory_copy((output + (i * ctx->state.width)), ctx->state.queue[i], ctx->state.width);
				utils_memory_secure_erase(ctx->state.queue[i], ctx->state.width);
			}
		}

		ctx->state.count = 0U;
		ctx->state.position = 0U;
		utils_memory_secure_erase((uint8_t*)ctx->state.tags, sizeof(ctx->state.tags));
	}
}

void hkds_message_queue_initialize(hkds_message_queue_state* ctx, size_t depth, size_t width, uint8_t* tag)
{
	HKDS_ASSERT(ctx != NULL);
	HKDS_ASSERT(depth != 0U);
	HKDS_ASSERT(width != 0U);

	ctx->state.queue = (uint8_t**)utils_memory_aligned_alloc(HKDS_QUEUE_ALIGNMENT, depth * sizeof(uint8_t*));

	if (ctx->state.queue != NULL)
	{
		ctx->tag = tag;

		for (size_t i = 0; i < depth; ++i)
		{
			ctx->state.queue[i] = utils_memory_aligned_alloc(HKDS_QUEUE_ALIGNMENT, width);

			if (ctx->state.queue[i] != NULL)
			{
				utils_memory_clear(ctx->state.queue[i], width);
			}
		}

		ctx->state.count = 0U;
		ctx->state.depth = depth;
		ctx->state.position = 0U;
		utils_memory_clear((uint8_t*)ctx->state.tags, HKDS_QUEUE_MAX_DEPTH);
		ctx->state.width = width;
	}
}

void hkds_message_queue_pop(hkds_message_queue_state* ctx, uint8_t* output, size_t outlen)
{
	HKDS_ASSERT(ctx != NULL);
	HKDS_ASSERT(output != NULL);
	HKDS_ASSERT(outlen != 0U);

	if (ctx->state.position != 0U)
	{
		if (!hkds_message_queue_empty(ctx) && outlen <= ctx->state.width)
		{
			utils_memory_copy(output, ctx->state.queue[0U], outlen);
			utils_memory_secure_erase(ctx->state.queue[0U], ctx->state.width);

			if (ctx->state.count > 1U)
			{
				for (size_t i = 1U; i < ctx->state.count; ++i)
				{
					utils_memory_copy(ctx->state.queue[i - 1U], ctx->state.queue[i], ctx->state.width);
					ctx->state.tags[i - 1U] = ctx->state.tags[i];
				}
			}

			utils_memory_secure_erase(ctx->state.queue[ctx->state.position - 1U], ctx->state.width);
			ctx->state.tags[ctx->state.position - 1U] = 0U;
			--ctx->state.count;
			--ctx->state.position;
		}
	}
}

void hkds_message_queue_push(hkds_message_queue_state* ctx, const uint8_t* input, size_t inplen)
{
	HKDS_ASSERT(ctx != NULL);
	HKDS_ASSERT(input != NULL);
	HKDS_ASSERT(inplen != 0U);

	uint64_t tag;

	if (ctx->state.position != ctx->state.depth)
	{
		tag = utils_integer_le8to64(ctx->tag);

		if (!hkds_message_queue_full(ctx) && inplen <= ctx->state.width)
		{
			utils_memory_copy(ctx->state.queue[ctx->state.position], input, inplen);
			ctx->state.tags[ctx->state.position] = tag;
			++ctx->state.position;
			++ctx->state.count;
		}
	}
}

bool hkds_message_queue_full(const hkds_message_queue_state* ctx)
{
	HKDS_ASSERT(ctx != NULL);

	bool res;

	res = false;

	if (ctx != NULL)
	{
		res = (bool)(ctx->state.count == ctx->state.depth);
	}

	return res;
}

bool hkds_message_queue_empty(const hkds_message_queue_state* ctx)
{
	HKDS_ASSERT(ctx != NULL);

	bool res;

	res = false;

	if (ctx != NULL)
	{
		res = (bool)(ctx->state.count == 0U);
	}

	return res;
}

size_t hkds_message_queue_count(const hkds_message_queue_state* ctx)
{
	HKDS_ASSERT(ctx != NULL);

	size_t res;

	res = 0U;

	if (ctx != NULL)
	{
		res = ctx->state.count;
	}

	return res;
}

/* block message extract */

size_t hkds_message_queue_extract_block_x8(hkds_message_queue_state* ctx, uint8_t output[HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE])
{
	size_t i;

	i = 0U;

	if (ctx->state.position >= HKDS_CACHX8_DEPTH)
	{
		for (i = 0U; i < HKDS_CACHX8_DEPTH; ++i)
		{
			hkds_message_queue_pop(ctx, output[i], ctx->state.width);
		}
	}

	return i;
}

size_t hkds_message_queue_extract_block_x64(hkds_message_queue_state* ctx, uint8_t output[HKDS_PARALLEL_DEPTH][HKDS_CACHX8_DEPTH][HKDS_MESSAGE_SIZE])
{
	size_t i;
	size_t j;

	i = 0U;
	j = 0U;

	if (ctx->state.position >= HKDS_CACHX64_SIZE)
	{
		for (i = 0U; i < HKDS_PARALLEL_DEPTH; ++i)
		{
			for (j = 0U; j < HKDS_CACHX8_DEPTH; ++j)
			{
				hkds_message_queue_pop(ctx, output[i][j], ctx->state.width);
			}
		}
	}

	return (i * j);
}

/* stream queue serialization */

size_t hkds_message_queue_extract_stream(hkds_message_queue_state* ctx, uint8_t* stream, size_t items)
{
	size_t i;

	i = 0U;

	if (ctx->state.position >= items)
	{
		for (i = 0U; i < items; ++i)
		{
			hkds_message_queue_pop(ctx, (stream + (i * ctx->state.width)), ctx->state.width);
		}
	}

	return i;
}


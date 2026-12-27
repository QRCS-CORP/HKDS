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
#include "keccak.h"
#include "utils.h"

static bool hkds_client_generate_transaction_key(hkds_client_state* state, uint8_t* tkey)
{
	uint32_t ktc;
	size_t idx;
	bool res;

	res = false;

	if (state != NULL && tkey != NULL)
	{
		if (state->cache_empty == false && state->ktc_exhausted == false)
		{
			ktc = utils_integer_be8to32(state->ksn + HKDS_DID_SIZE);
			idx = (size_t)(ktc % HKDS_CACHE_SIZE);

			/* copy the key and erase the consumed cache entry */
			utils_memory_copy(tkey, state->tkc[idx], HKDS_MESSAGE_SIZE);
			utils_memory_secure_erase(state->tkc[idx], HKDS_MESSAGE_SIZE);

			if (ktc == 0xFFFFFFFFU)
			{
				/*
				 * The final representable transaction-key block has now
				 * been consumed. Do not increment the KTC, because doing
				 * so would wrap the counter to zero and repeat key space.
				 */
				state->ktc_exhausted = true;
				state->cache_empty = true;
			}
			else
			{
				utils_integer_be8increment(state->ksn + HKDS_DID_SIZE, HKDS_TKC_SIZE);

				if (idx == HKDS_CACHE_SIZE - 1U)
				{
					state->cache_empty = true;
				}
			}

			res = true;
		}
	}

	return res;
}

static void hkds_client_get_tms(const hkds_client_state* state, uint8_t* tms)
{
	/* copy the ksn and mac name to the token mac string */
	utils_memory_copy(tms, state->ksn, HKDS_KSN_SIZE);
	utils_memory_copy((tms + HKDS_KSN_SIZE), hkds_mac_name, HKDS_NAME_SIZE);
}

bool hkds_client_is_exhausted(const hkds_client_state* state)
{
	HKDS_ASSERT(state != NULL);

	bool res;

	res = true;

	if (state != NULL)
	{
		res = state->ktc_exhausted;
	}

	return res;
}

bool hkds_client_decrypt_token(hkds_client_state* state, const uint8_t* etok, uint8_t* token)
{
	HKDS_ASSERT(state != NULL);
	HKDS_ASSERT(etok != NULL);
	HKDS_ASSERT(token != NULL);

	uint8_t ctok[HKDS_CTOK_SIZE] = { 0U };
	uint8_t mtk[HKDS_TAG_SIZE] = { 0U };
	uint8_t tms[HKDS_TMS_SIZE] = { 0U };
	uint8_t tmpk[HKDS_CTOK_SIZE + HKDS_EDK_SIZE] = { 0U };
	uint32_t tkc;
	bool res;

	res = false;

	if (state != NULL && etok != NULL && token != NULL)
	{
		/* add the cache counter to customization string */
		tkc = utils_integer_be8to32(state->ksn + HKDS_DID_SIZE) / HKDS_CACHE_SIZE;
		utils_integer_be32to8(ctok, tkc);

		/* add the mode algorithm name to customization string */
		utils_memory_copy(ctok + HKDS_TKC_SIZE, hkds_formal_name, HKDS_NAME_SIZE);

		/* add the device id to the customization string */
		utils_memory_copy(ctok + HKDS_TKC_SIZE + HKDS_NAME_SIZE,
			state->ksn, HKDS_DID_SIZE);

		/* get the token MAC key string */
		hkds_client_get_tms(state, tms);

		/* authenticate the encrypted token */
#if defined(HKDS_SHAKE_128)
		hkds_kmac128_compute(mtk, HKDS_TAG_SIZE, etok, HKDS_STK_SIZE,
			state->edk, HKDS_EDK_SIZE, tms, HKDS_TMS_SIZE);
#elif defined(HKDS_SHAKE_256)
		hkds_kmac256_compute(mtk, HKDS_TAG_SIZE, etok, HKDS_STK_SIZE,
			state->edk, HKDS_EDK_SIZE, tms, HKDS_TMS_SIZE);
#else
		hkds_kmac512_compute(mtk, HKDS_TAG_SIZE, etok, HKDS_STK_SIZE,
			state->edk, HKDS_EDK_SIZE, tms, HKDS_TMS_SIZE);
#endif

		if (utils_integer_verify(etok + HKDS_STK_SIZE, mtk, HKDS_TAG_SIZE) == 0)
		{
			res = true;
		}

		if (res == true)
		{
			/* combine CTOK and EDK to create the token pad input */
			utils_memory_copy(tmpk, ctok, HKDS_CTOK_SIZE);
			utils_memory_copy(tmpk + HKDS_CTOK_SIZE,
				state->edk, HKDS_EDK_SIZE);

			/* generate the token encryption pad */
#if defined(HKDS_SHAKE_128)
			hkds_shake128_compute(token, HKDS_STK_SIZE, tmpk, sizeof(tmpk));
#elif defined(HKDS_SHAKE_256)
			hkds_shake256_compute(token, HKDS_STK_SIZE, tmpk, sizeof(tmpk));
#else
			hkds_shake512_compute(token, HKDS_STK_SIZE, tmpk, sizeof(tmpk));
#endif

			/* decrypt the token */
			for (size_t i = 0U; i < HKDS_STK_SIZE; ++i)
			{
				token[i] ^= etok[i];
			}
		}
		else
		{
			utils_memory_secure_erase(token, HKDS_STK_SIZE);
		}
	}

	/* erase transient authentication and EDK-derived material */
	utils_memory_secure_erase(mtk, sizeof(mtk));
	utils_memory_secure_erase(tmpk, sizeof(tmpk));

	return res;
}

bool hkds_client_encrypt_message(hkds_client_state* state, const uint8_t* plaintext, uint8_t* ciphertext)
{
	HKDS_ASSERT(state != NULL);
	HKDS_ASSERT(plaintext != NULL);
	HKDS_ASSERT(ciphertext != NULL);

	bool res;

	res = false;

	if (state != NULL && plaintext != NULL && ciphertext != NULL)
	{
		/* extract the next transaction key if the counter remains usable */
		if (hkds_client_generate_transaction_key(state, ciphertext) == true)
		{
			/* encrypt the message */
			for (size_t i = 0U; i < HKDS_MESSAGE_SIZE; ++i)
			{
				ciphertext[i] ^= plaintext[i];
			}

			res = true;
		}
	}

	return res;
}

bool hkds_client_encrypt_authenticate_message(hkds_client_state* state, const uint8_t* plaintext, const uint8_t* data, size_t datalen, uint8_t* ciphertext)
{
	HKDS_ASSERT(state != NULL);
	HKDS_ASSERT(plaintext != NULL);
	HKDS_ASSERT(data != NULL);
	HKDS_ASSERT(ciphertext != NULL);

	uint8_t code[HKDS_TAG_SIZE] = { 0U };
	uint8_t ctxt[HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t hkey[HKDS_MESSAGE_SIZE] = { 0U };
	uint32_t ktc;
	size_t idx;
	bool res;

	res = false;

	if (state != NULL && plaintext != NULL && data != NULL && ciphertext != NULL)
	{
		if (state->cache_empty == false && state->ktc_exhausted == false)
		{
			ktc = utils_integer_be8to32(state->ksn + HKDS_DID_SIZE);
			idx = (size_t)(ktc % HKDS_CACHE_SIZE);

			if (ktc < 0xFFFFFFFFU && idx + 1U < HKDS_CACHE_SIZE)
			{
				/* extract the encryption key */
				if (hkds_client_generate_transaction_key(state, ctxt) == true)
				{
					for (size_t i = 0U; i < HKDS_MESSAGE_SIZE; ++i)
					{
						ctxt[i] ^= plaintext[i];
					}

					/* extract the authentication key */
					if (hkds_client_generate_transaction_key(state, hkey) == true)
					{
#if defined(HKDS_SHAKE_128)
						hkds_kmac128_compute(code, sizeof(code), ctxt, sizeof(ctxt),
							hkey, sizeof(hkey), data, datalen);
#elif defined(HKDS_SHAKE_256)
						hkds_kmac256_compute(code, sizeof(code), ctxt, sizeof(ctxt),
							hkey, sizeof(hkey), data, datalen);
#else
						hkds_kmac512_compute(code, sizeof(code), ctxt, sizeof(ctxt),
							hkey, sizeof(hkey), data, datalen);
#endif

						utils_memory_copy(ciphertext, ctxt, sizeof(ctxt));
						utils_memory_copy(ciphertext + sizeof(ctxt), code, sizeof(code));

						res = true;
					}
				}
			}
		}
	}

	/* hkey is the one-time KMAC transaction key.
	 * ctxt initially contains the one-time encryption key before XOR. */
	utils_memory_secure_erase(hkey, sizeof(hkey));
	utils_memory_secure_erase(ctxt, sizeof(ctxt));
	utils_memory_secure_erase(code, sizeof(code));

	return res;
}

void hkds_client_generate_cache(hkds_client_state* state, uint8_t* token)
{
	HKDS_ASSERT(state != NULL);
	HKDS_ASSERT(token != NULL);

	uint8_t skey[HKDS_CACHE_SIZE * HKDS_MESSAGE_SIZE] = { 0U };
	uint8_t tmpk[HKDS_STK_SIZE + HKDS_EDK_SIZE] = { 0U };

	if (state != NULL && token != NULL)
	{
		if (state->ktc_exhausted == false)
		{
			/* combine the token and EDK keys */
			utils_memory_copy(tmpk, token, HKDS_STK_SIZE);
			utils_memory_copy(tmpk + HKDS_STK_SIZE,
				state->edk, HKDS_EDK_SIZE);

			/* generate the transaction key cache */
#if defined(HKDS_SHAKE_128)
			hkds_shake128_compute(skey, sizeof(skey), tmpk, sizeof(tmpk));
#elif defined(HKDS_SHAKE_256)
			hkds_shake256_compute(skey, sizeof(skey), tmpk, sizeof(tmpk));
#else
			hkds_shake512_compute(skey, sizeof(skey), tmpk, sizeof(tmpk));
#endif

			for (size_t i = 0U; i < HKDS_CACHE_SIZE; ++i)
			{
				utils_memory_copy(state->tkc[i],
					skey + (i * HKDS_MESSAGE_SIZE),
					HKDS_MESSAGE_SIZE);
			}

			state->cache_empty = false;
		}
		else
		{
			state->cache_empty = true;
		}
	}

	/* cache generation is the terminal consumer of TOK.
	 * destroy both the caller-owned token and all expanded temporary key material. */
	if (token != NULL)
	{
		utils_memory_secure_erase(token, HKDS_STK_SIZE);
	}

	utils_memory_secure_erase(skey, sizeof(skey));
	utils_memory_secure_erase(tmpk, sizeof(tmpk));
}

void hkds_client_initialize_state(hkds_client_state* state, const uint8_t* edk, const uint8_t* did)
{
	HKDS_ASSERT(state != NULL);
	HKDS_ASSERT(edk != NULL);
	HKDS_ASSERT(did != NULL);

	if (state != NULL && edk != NULL && did != NULL)
	{
		/* copy the EDK and KSN, and clear the key-cache members */
		utils_memory_copy(state->edk, edk, HKDS_EDK_SIZE);
		utils_memory_copy(state->ksn, did, HKDS_DID_SIZE);
		utils_memory_clear(state->ksn + HKDS_DID_SIZE, HKDS_TKC_SIZE);

		for (size_t i = 0U; i < HKDS_CACHE_SIZE; ++i)
		{
			utils_memory_clear(state->tkc[i], HKDS_MESSAGE_SIZE);
		}

		state->cache_empty = true;
		state->ktc_exhausted = false;
	}
}

/*
 * Copyright (c) 2026, Zhaoqi Xu.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the copyright holder nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDER AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE
 * COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
 * USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#include "contiki.h"
#include "snmp.h"
#include "snmp-ber.h"
#include "unit-test.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

PROCESS(run_tests, "SNMP BER unit tests");
AUTOSTART_PROCESSES(&run_tests);

UNIT_TEST_REGISTER(oid_zero_length, "Reject zero-length OID");
UNIT_TEST_REGISTER(oid_truncated_len, "Reject OID with length exceeding packet");
UNIT_TEST_REGISTER(oid_truncated_subid, "Reject OID with trailing continuation bit");
UNIT_TEST_REGISTER(oid_five_byte_subid, "Decode 5-byte uint32_t OID sub-identifier");
UNIT_TEST_REGISTER(oid_overflow_subid, "Reject OID sub-identifier overflowing uint32_t");
UNIT_TEST_REGISTER(int_zero_length, "Reject zero-length integer");

static void
init_packet(snmp_packet_t *pkt, uint8_t *buf, uint16_t len)
{
  memset(pkt, 0, sizeof(*pkt));
  pkt->in = buf;
  pkt->used = len;
  pkt->max = len;
}

UNIT_TEST(oid_zero_length)
{
  uint8_t buf[] = { BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x00, 0x05, 0x00 };
  snmp_packet_t pkt;
  snmp_oid_t oid;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 0);
  UNIT_TEST_ASSERT(pkt.used == 2);
  UNIT_TEST_END();
}

UNIT_TEST(oid_truncated_len)
{
  uint8_t buf[] = { BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x05, 0x2B, 0x06 };
  snmp_packet_t pkt;
  snmp_oid_t oid;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 0);
  UNIT_TEST_END();
}

UNIT_TEST(oid_truncated_subid)
{
  /* OID length 2 (0x2B, 0x81), followed by NULL TLV (0x05, 0x00).
   * The second byte has the continuation bit set at the end of the OID. */
  uint8_t buf[] = { BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x02, 0x2B, 0x81, 0x05, 0x00 };
  snmp_packet_t pkt;
  snmp_oid_t oid;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 0);
  UNIT_TEST_ASSERT(pkt.used == 2);
  UNIT_TEST_END();
}

UNIT_TEST(oid_five_byte_subid)
{
  /* 1.3.4294967295 (0xFFFFFFFF encoded as 8F FF FF FF 7F), followed by NULL TLV */
  uint8_t buf[] = {
    BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x06,
    0x2B, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F,
    BER_DATA_TYPE_NULL, 0x00
  };
  snmp_packet_t pkt;
  snmp_oid_t oid;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 1);
  UNIT_TEST_ASSERT(oid.length == 3);
  UNIT_TEST_ASSERT(oid.data[0] == 1);
  UNIT_TEST_ASSERT(oid.data[1] == 3);
  UNIT_TEST_ASSERT(oid.data[2] == 0xFFFFFFFFU);
  UNIT_TEST_ASSERT(pkt.used == 2);
  UNIT_TEST_ASSERT(snmp_ber_decode_null(&pkt) == 1);
  UNIT_TEST_ASSERT(pkt.used == 0);
  UNIT_TEST_END();
}

UNIT_TEST(oid_overflow_subid)
{
  /* 5-byte sub-identifier 0x100000000 (90 80 80 80 00) overflows uint32_t */
  uint8_t buf[] = {
    BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x06,
    0x2B, 0x90, 0x80, 0x80, 0x80, 0x00
  };
  /* 6-byte sub-identifier also overflows uint32_t */
  uint8_t buf6[] = {
    BER_DATA_TYPE_OBJECT_IDENTIFIER, 0x07,
    0x2B, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00
  };
  snmp_packet_t pkt;
  snmp_oid_t oid;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 0);
  init_packet(&pkt, buf6, sizeof(buf6));
  UNIT_TEST_ASSERT(snmp_ber_decode_oid(&pkt, &oid) == 0);
  UNIT_TEST_END();
}

UNIT_TEST(int_zero_length)
{
  uint8_t buf[] = { BER_DATA_TYPE_INTEGER, 0x00, 0x05, 0x00 };
  snmp_packet_t pkt;
  uint32_t val = 0;

  UNIT_TEST_BEGIN();
  init_packet(&pkt, buf, sizeof(buf));
  UNIT_TEST_ASSERT(snmp_ber_decode_integer(&pkt, &val) == 0);
  UNIT_TEST_END();
}

PROCESS_THREAD(run_tests, ev, data)
{
  PROCESS_BEGIN();

  printf("Run unit-test\n");

  UNIT_TEST_RUN(oid_zero_length);
  UNIT_TEST_RUN(oid_truncated_len);
  UNIT_TEST_RUN(oid_truncated_subid);
  UNIT_TEST_RUN(oid_five_byte_subid);
  UNIT_TEST_RUN(oid_overflow_subid);
  UNIT_TEST_RUN(int_zero_length);

  if(UNIT_TEST_PASSED(oid_zero_length) &&
     UNIT_TEST_PASSED(oid_truncated_len) &&
     UNIT_TEST_PASSED(oid_truncated_subid) &&
     UNIT_TEST_PASSED(oid_five_byte_subid) &&
     UNIT_TEST_PASSED(oid_overflow_subid) &&
     UNIT_TEST_PASSED(int_zero_length)) {
    printf("=check-me= DONE\n");
  } else {
    printf("=check-me= FAILED\n");
  }

  PROCESS_END();
}

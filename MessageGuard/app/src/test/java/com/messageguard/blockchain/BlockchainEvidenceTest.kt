package com.messageguard.blockchain

import org.junit.Assert.*
import org.junit.Test

class BlockchainEvidenceTest {

    @Test
    fun testBlockchainEvidenceAnchoringAndVerification() {
        val payload1 = "CASE-101: MALICIOUS: SPF=FAIL: IP=185.220.101.5"
        val record1 = BlockchainEvidenceLedger.anchorCase("CASE-101", payload1)

        assertEquals("CASE-101", record1.caseId)
        assertTrue(record1.blockIndex > 0)
        assertTrue(BlockchainEvidenceLedger.verifyChain())

        val payload2 = "CASE-102: SAFE: SPF=PASS: IP=192.30.252.1"
        val record2 = BlockchainEvidenceLedger.anchorCase("CASE-102", payload2)
        assertEquals("CASE-102", record2.caseId)
        assertEquals(record1.payloadHash, record2.previousHash)
        assertTrue(BlockchainEvidenceLedger.verifyChain())
    }
}

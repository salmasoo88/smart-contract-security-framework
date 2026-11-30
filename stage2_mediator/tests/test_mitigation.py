import unittest

from s3_guard_stage2.comparison import compare_runs
from s3_guard_stage2.mitigation import propose_mitigation


class MitigationTests(unittest.TestCase):
    def test_unchecked_low_level_call_creates_a_separate_patch(self):
        source = 'pragma solidity ^0.5.11; contract A { function f(address payable recipient, uint amount) public { recipient.call.value(amount)(""); } }'
        proposal = propose_mitigation(source, "unchecked external call")
        self.assertTrue(proposal.supported)
        self.assertNotEqual(proposal.patched_source, source)
        self.assertIn("require(sent", proposal.patched_source)
        self.assertNotEqual(proposal.original_sha256, proposal.patched_sha256)

    def test_reentrancy_does_not_receive_an_unreliable_automatic_rewrite(self):
        proposal = propose_mitigation("contract A {}", "reentrancy")
        self.assertFalse(proposal.supported)
        self.assertIsNone(proposal.patched_source)

    def test_comparison_is_descriptive(self):
        rows = compare_runs({"full_decision": "REVIEW", "deployment_status": "success"}, {"full_decision": "DEPLOY", "deployment_status": "success"})
        self.assertEqual(rows[-1]["measurement"], "Mediator decision")
        self.assertEqual(rows[-1]["mitigated"], "DEPLOY")

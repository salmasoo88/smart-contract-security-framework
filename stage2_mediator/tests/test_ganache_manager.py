import unittest
from unittest.mock import patch

from s3_guard_stage2.ganache_manager import GanacheConfig, GanacheProcess, GanacheStatus, inspect_ganache


class GanacheManagerTests(unittest.TestCase):
    def test_rejects_non_loopback_configuration(self):
        with self.assertRaises(ValueError):
            GanacheConfig(host="example.org").validate()

    @patch("s3_guard_stage2.ganache_manager.find_ganache", return_value=None)
    def test_missing_ganache_is_explicit(self, _find):
        result = GanacheProcess(GanacheConfig(port=65533)).start(timeout_seconds=0.01)
        self.assertFalse(result.reachable)
        self.assertIn("not found", result.error)

    @patch("s3_guard_stage2.ganache_manager.find_ganache", return_value="ganache")
    def test_status_retains_endpoint_when_rpc_is_unavailable(self, _find):
        result = inspect_ganache(GanacheConfig(port=65534))
        self.assertEqual(result.rpc_url, "http://127.0.0.1:65534")
        self.assertFalse(result.reachable)

    @patch.dict("os.environ", {"S3_GUARD_GANACHE_EXECUTABLE": "C:/missing/ganache.cmd"})
    def test_ignores_a_missing_configured_ganache_path(self):
        from s3_guard_stage2.ganache_manager import find_ganache
        self.assertNotEqual(find_ganache(), "C:/missing/ganache.cmd")

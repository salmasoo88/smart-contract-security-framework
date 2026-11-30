import unittest


class DashboardImportTests(unittest.TestCase):
    def test_dashboard_module_imports_without_starting_streamlit(self):
        import s3_guard_stage2.webapp as webapp
        self.assertTrue(callable(webapp.main))

    def test_state_changing_probe_requires_explicit_existing_runtime_context(self):
        from s3_guard_stage2.dashboard_service import run_selected_state_changing_probe
        with self.assertRaises(ValueError):
            run_selected_state_changing_probe({}, web3=object(), function_name="change", arguments=[], gas_limit=100000)

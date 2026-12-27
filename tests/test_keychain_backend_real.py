from __future__ import annotations

import argparse
import io
import json
import shutil
import sys
import unittest
from contextlib import redirect_stdout

from secrets_kit.backends.keychain import (
    check_security_cli,
    delete_keychain,
    delete_secret,
    get_secret,
    get_secret_metadata,
    make_temp_keychain,
    secret_exists,
    set_secret,
)


@unittest.skipUnless(sys.platform == "darwin", "macOS-only backend test")
@unittest.skipUnless(check_security_cli(), "security CLI not available")
@unittest.skip("Direct Keychain CRUD is retired; migration tests cover legacy Keychain reads")
class KeychainBackendRealTest(unittest.TestCase):
    def test_temp_keychain_crud_and_metadata(self) -> None:
        fixture = make_temp_keychain()
        path = fixture["path"]
        try:
            set_secret(
                service="seckit-test",
                account="tester",
                name="OPENAI_API_KEY",
                value="sk-test",
                label="OPENAI_API_KEY",
                comment='{"name":"OPENAI_API_KEY","service":"seckit-test","account":"tester"}',
                path=path,
            )
            self.assertTrue(
                secret_exists(
                    service="seckit-test", account="tester", name="OPENAI_API_KEY", path=path
                )
            )
            self.assertEqual(
                get_secret(
                    service="seckit-test", account="tester", name="OPENAI_API_KEY", path=path
                ),
                "sk-test",
            )
            metadata = get_secret_metadata(
                service="seckit-test", account="tester", name="OPENAI_API_KEY", path=path
            )
            self.assertEqual(metadata["account"], "tester")
            self.assertEqual(metadata["label"], "OPENAI_API_KEY")
            self.assertIn('"service":"seckit-test"', metadata["comment"])
            self.assertNotIn("raw", metadata)
            self.assertNotIn("sk-test", json.dumps(metadata))
            from secrets_kit.cli.commands.explain import cmd_explain

            output = io.StringIO()
            with redirect_stdout(output):
                result = cmd_explain(args=argparse.Namespace(
                    name="OPENAI_API_KEY", service="seckit-test", account="tester",
                    backend="keychain", keychain=path,
                ))
            self.assertEqual(result, 0)
            self.assertNotIn("sk-test", output.getvalue())
            self.assertNotIn("raw", json.loads(output.getvalue())["keychain_fields"])
            delete_secret(service="seckit-test", account="tester", name="OPENAI_API_KEY", path=path)
            self.assertFalse(
                secret_exists(
                    service="seckit-test", account="tester", name="OPENAI_API_KEY", path=path
                )
            )
        finally:
            try:
                delete_keychain(path=path)
            finally:
                shutil.rmtree(fixture["directory"], ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

import unittest

from app.parser import parse_log


class ParseLogTests(unittest.TestCase):
    def test_normalizes_auth_failure_and_http_status(self):
        records, skipped = parse_log(
            '{"timestamp":"2026-01-02T03:04:05Z","ip":"203.0.113.8","user":"alice","result":"failure"}\n'
            '203.0.113.9 - - [02/Jan/2026:03:05:06 +0000] "GET /login HTTP/1.1" 401 128\n'
            'unrecognized input\n'
        )
        self.assertEqual(skipped, 1)
        self.assertEqual(len(records), 2)
        self.assertTrue(records[0]["failed"])
        self.assertEqual(records[0]["username"], "alice")
        self.assertTrue(records[1]["failed"])
        self.assertEqual(records[1]["status"], 401)
        self.assertEqual(records[1]["path"], "/login")

    def test_parses_ssh_failed_login(self):
        records, skipped = parse_log(
            "Nov 30 12:00:00 server sshd[123]: Failed password for invalid user admin from 198.51.100.4 port 22 ssh2"
        )
        self.assertEqual(skipped, 0)
        self.assertEqual(records[0]["source_ip"], "198.51.100.4")
        self.assertTrue(records[0]["failed"])
        self.assertEqual(records[0]["event_type"], "authentication_failure")


if __name__ == "__main__":
    unittest.main()

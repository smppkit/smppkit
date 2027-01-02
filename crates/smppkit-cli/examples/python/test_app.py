"""Tests app.py against the mock SMSC, without any operator.

    pip install smpplib
    cargo build -p smppkit-cli
    SMPPKIT=target/debug/smppkit python3 -m unittest discover -v crates/smppkit-cli/examples/python

Without SMPPKIT, it runs the `smppkit` command that is installed.
"""

import json
import os
import re
import subprocess
import tempfile
import threading
import unittest

import smpplib.exceptions

from app import send_code


class MockSmsc:
    """Runs `smppkit mock`, and sends the receipt of each message it accepts."""

    def __init__(self, *rules):
        self.log = []
        command = [os.environ.get("SMPPKIT", "smppkit"), "mock", "--port", "0"]
        self.script = None
        if rules:
            self.script = tempfile.NamedTemporaryFile("w", suffix=".json")
            json.dump({"rules": rules}, self.script)
            self.script.flush()
            command += ["--script", self.script.name]
        # The mock stops when its standard input closes, so it needs one.
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        # Port 0 takes a free port. The first line tells which one.
        first = self.process.stdout.readline()
        self.port = int(re.search(r"listening on \S+:(\d+)", first).group(1))
        self.reader = threading.Thread(target=self._read)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            self.log.append(line)
            if accepted := re.search(r"hint: type  (receipt \S+)", line):
                self.process.stdin.write(accepted.group(1) + "\n")
                self.process.stdin.flush()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.process.terminate()
        self.process.wait()
        self.reader.join()
        self.process.stdin.close()
        self.process.stdout.close()
        if self.script:
            self.script.close()

    def messages(self):
        """The messages received, as the mock logs them."""
        return [line for line in self.log if "← submit_sm " in line]


class SendCode(unittest.TestCase):
    def test_the_code_is_sent(self):
        with MockSmsc() as smsc:
            state = send_code("127.0.0.1", smsc.port, "33600000000", "493817")
            self.assertEqual(state, "DELIVRD")
            self.assertEqual(len(smsc.messages()), 1)
            self.assertIn('to="33600000000" msg="Your code is 493817"', smsc.messages()[0])

    def test_it_tries_again_when_throttled(self):
        throttled = {"on": "submit_sm", "nth": 1, "answer": "ESME_RTHROTTLED"}
        with MockSmsc(throttled) as smsc:
            send_code("127.0.0.1", smsc.port, "33600000000", "493817")
            self.assertEqual(len(smsc.messages()), 2)

    def test_a_wrong_password_is_an_error(self):
        refused = {"on": "bind", "answer": "ESME_RINVPASWD"}
        with MockSmsc(refused) as smsc:
            with self.assertRaises(smpplib.exceptions.PDUError):
                send_code("127.0.0.1", smsc.port, "33600000000", "493817")
            self.assertEqual(smsc.messages(), [])


if __name__ == "__main__":
    unittest.main()

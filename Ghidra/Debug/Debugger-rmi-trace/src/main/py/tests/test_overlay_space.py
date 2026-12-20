## ###
# IP: GHIDRA
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
##

import unittest
from unittest.mock import Mock

from ghidratrace.client import RemoteResult, Trace, TraceRmiError


class TestOverlaySpace(unittest.TestCase):
    def setUp(self):
        client = Mock()
        self.trace = Trace(client, 1, None)
        self.send = client._create_overlay_space
        self.reply = RemoteResult("reply_create_overlay", lambda reply: None)
        self.send.return_value = self.reply

    def create(self):
        return self.trace.create_overlay_space("ram", "overlay")

    def test_failed_request_can_be_retried(self):
        self.assertIs(self.reply, self.create())
        self.reply.set_exception(TraceRmiError("failed"))
        self.send.return_value = None
        self.create()
        self.create()
        self.assertEqual(2, self.send.call_count)

    def test_already_failed_request(self):
        self.reply.set_exception(TraceRmiError("failed"))
        self.create()
        self.create()
        self.assertEqual(2, self.send.call_count)

    def test_pending_and_successful_requests_are_cached(self):
        self.create()
        self.create()
        self.reply.set_result(None)
        self.create()
        self.send.assert_called_once_with(1, "ram", "overlay")

    def test_cancelled_request_can_be_retried(self):
        self.create()
        self.reply.cancel()
        self.create()
        self.assertEqual(2, self.send.call_count)

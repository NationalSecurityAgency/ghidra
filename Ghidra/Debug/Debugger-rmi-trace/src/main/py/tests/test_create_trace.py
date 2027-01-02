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
from unittest.mock import Mock, patch

from ghidratrace.client import Client, Receiver, RemoteResult, TraceRmiError


class TestCreateTrace(unittest.TestCase):
    def setUp(self):
        with patch.object(Receiver, "start"), patch.object(Client, "_negotiate"):
            self.client = Client(Mock(), "test", Mock())
        self.send = self.client._batch_or_now = Mock()

    def create(self):
        return self.client.create_trace("test", "test", extra=None)

    def test_rejected_creation(self):
        self.send.side_effect = TraceRmiError("rejected")
        with self.assertRaises(TraceRmiError):
            self.create()
        self.assertFalse(self.client._traces)

    def test_rejected_batch_creation(self):
        reply = RemoteResult("reply_create_trace", lambda r: None)
        self.send.return_value = reply
        trace = self.create()
        self.assertIs(trace, self.client._traces[trace.id])
        reply.set_exception(TraceRmiError("rejected"))
        self.assertNotIn(trace.id, self.client._traces)
        trace.close()
        self.send.assert_called_once()

    def test_successful_batch_creation(self):
        reply = RemoteResult("reply_create_trace", lambda r: None)
        self.send.return_value = reply
        trace = self.create()
        reply.set_result(None)
        self.assertIs(trace, self.client._traces[trace.id])
        self.assertFalse(trace.closed)

    def test_close_before_rejection(self):
        reply = RemoteResult("reply_create_trace", lambda r: None)
        self.send.return_value = reply
        trace = self.create()
        self.send.return_value = None
        trace.close()
        reply.set_exception(TraceRmiError("rejected"))
        self.assertFalse(self.client._traces)
        self.assertTrue(trace.closed)

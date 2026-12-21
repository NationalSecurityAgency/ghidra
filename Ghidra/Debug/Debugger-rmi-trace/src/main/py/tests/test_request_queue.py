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

from ghidratrace import trace_rmi_pb2 as bufs
from ghidratrace.client import Client, Receiver


class TestRequestQueue(unittest.TestCase):
    def setUp(self):
        with patch.object(Receiver, "start"), patch.object(Client, "_negotiate"):
            self.client = Client(Mock(), "test", Mock())
        self.client.start_batch()

    def enqueue(self, value):
        msg = bufs.RootMessage()
        msg.request_close_trace.oid.id = value
        return self.client._batch_or_now(
            msg, "reply_close_trace", lambda reply: value)

    def test_failed_send_preserves_reply_order(self):
        first = self.enqueue(1)
        self.client.s.sendall.side_effect = OSError("send failed")
        with self.assertRaises(OSError):
            self.enqueue(2)
        self.client.s.sendall.side_effect = None
        third = self.enqueue(3)
        reply = bufs.RootMessage()
        reply.reply_close_trace.SetInParent()
        self.client.receiver._handle_reply(reply)
        self.client.receiver._handle_reply(reply)
        self.assertTrue(first.done())
        self.assertTrue(third.done())
        self.assertEqual([1, 3], self.client.end_batch())

    def test_serialization_failure_before_send(self):
        msg = Mock()
        msg.SerializeToString.side_effect = ValueError("invalid message")
        with self.assertRaises(ValueError):
            self.client._now(msg, "reply_close_trace", lambda reply: None)
        self.client.s.sendall.assert_not_called()
        self.assertFalse(self.client.receiver.req_queue)

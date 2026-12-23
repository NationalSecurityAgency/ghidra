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
from concurrent.futures import wait
from unittest.mock import Mock

from ghidratrace import trace_rmi_pb2 as bufs
from ghidratrace.client import Receiver


class TestCancelledReply(unittest.TestCase):
    def test_cancelled_reply(self):
        for field in ("reply_close_trace", "error", "reply_save_trace"):
            with self.subTest(field=field):
                receiver = Receiver(Mock())
                handler = Mock()
                first = receiver._recv("reply_close_trace", handler)
                second = receiver._recv("reply_save_trace", lambda reply: 42)
                self.assertTrue(first.cancel())

                reply = bufs.RootMessage()
                getattr(reply, field).SetInParent()
                receiver._handle_reply(reply)
                handler.assert_not_called()
                self.assertTrue(first.cancelled())
                self.assertIn(first, wait([first], timeout=0).done)

                reply = bufs.RootMessage()
                reply.reply_save_trace.SetInParent()
                receiver._handle_reply(reply)
                self.assertEqual(42, second.result(timeout=0))

    def test_cancellation_during_reply_conversion(self):
        receiver = Receiver(Mock())
        request = receiver._recv("reply_save_trace", lambda reply: request.cancel())
        reply = bufs.RootMessage()
        reply.reply_save_trace.SetInParent()
        receiver._handle_reply(reply)
        self.assertFalse(request.result(timeout=0))

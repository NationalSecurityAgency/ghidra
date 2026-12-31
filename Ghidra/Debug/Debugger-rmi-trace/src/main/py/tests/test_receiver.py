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

import socket
import unittest
from types import SimpleNamespace

from ghidratrace.client import Receiver


class TestReceiver(unittest.TestCase):
    def test_disconnect_fails_pending_requests(self):
        local, peer = socket.socketpair()
        with local, peer:
            receiver = Receiver(SimpleNamespace(s=local))
            pending = receiver._recv("reply_close_trace", lambda reply: None)
            cancelled = receiver._recv("reply_close_trace", lambda reply: None)
            cancelled.cancel()
            last = receiver._recv("reply_close_trace", lambda reply: None)
            receiver.start()
            peer.close()
            receiver.join(timeout=5)
            self.assertFalse(receiver.is_alive())
            self.assertTrue(cancelled.cancelled())
            for request in (pending, last):
                self.assertTrue(request.done())
                with self.assertRaises(ConnectionError):
                    request.result()
            with self.assertRaises(ConnectionError):
                receiver._recv("reply_close_trace", lambda reply: None)

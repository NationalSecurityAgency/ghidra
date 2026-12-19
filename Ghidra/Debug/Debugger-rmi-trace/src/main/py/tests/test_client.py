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

from ghidratrace import sch, trace_rmi_pb2 as bufs
from ghidratrace.client import Client


class TestClient(unittest.TestCase):
    def test_char_round_trip(self):
        for code in (0, 65, 0xffff):
            with self.subTest(code=code):
                original = bufs.Value(char_value=code)
                result = bufs.Value()
                Client._write_value(result, *Client._read_value(original))
                self.assertEqual(original, result)

    def test_invalid_char_strings(self):
        for value in ("", "ab", chr(0x10000)):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Client._write_value(bufs.Value(), value, sch.CHAR)

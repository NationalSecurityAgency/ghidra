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

import sys
import unittest
from typing import Optional

from ghidratrace import sch
from ghidratrace.client import MethodRegistry


class TestMethodRegistry(unittest.TestCase):
    def test_optional(self):
        def example(value: Optional[int] = None) -> Optional[str]:
            pass

        method = MethodRegistry.create_method(example)
        self.assertEqual(sch.LONG, method.parameters[0].schema)
        self.assertEqual(sch.STRING, method.return_schema)

    @unittest.skipUnless(sys.version_info >= (3, 10), "requires PEP 604")
    def test_optional_union(self):
        def example(value: int | None = None) -> str | None:
            pass

        method = MethodRegistry.create_method(example)
        self.assertEqual(sch.LONG, method.parameters[0].schema)
        self.assertEqual(sch.STRING, method.return_schema)

    @unittest.skipUnless(sys.version_info >= (3, 10), "requires PEP 604")
    def test_unsupported_union(self):
        def example(value: int | str | None):
            pass

        with self.assertRaises(TypeError):
            MethodRegistry.create_method(example)

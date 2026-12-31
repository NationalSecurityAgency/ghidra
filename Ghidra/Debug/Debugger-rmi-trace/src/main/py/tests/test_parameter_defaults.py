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
from typing import Annotated, Any

from ghidratrace import sch, trace_rmi_pb2 as bufs
from ghidratrace.client import Client, MethodRegistry, ParamDesc


class TestParameterDefaults(unittest.TestCase):
    def encode_default(self, func):
        method = bufs.Method()
        Client._write_method(method, MethodRegistry.create_method(func))
        return method.parameters[0].default_value

    def test_integer_default(self):
        def example(count: Annotated[int, ParamDesc(schema=sch.INT)] = 42):
            pass

        self.assertEqual(bufs.Value(int_value=42), self.encode_default(example))

    def test_array_default(self):
        def example(ids: Annotated[tuple, ParamDesc(schema=sch.INT_ARR)] = (1, 2)):
            pass

        default = self.encode_default(example)
        self.assertEqual([1, 2], list(default.int_arr_value.arr))

    def test_inferred_default(self):
        def example(count: Any = 42):
            pass

        self.assertEqual(bufs.Value(long_value=42), self.encode_default(example))

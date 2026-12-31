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
from concurrent.futures import Future
from unittest.mock import Mock

from ghidratrace import sch
from ghidratrace.client import AddressRange, DetachedObject, Lifespan, Trace


class TestTraceQueries(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.trace = Trace(self.client, 1, None)

    def test_values(self):
        reply = self.client._get_values.return_value = Future()
        result = self.trace.get_values("*")
        reply.set_result([(DetachedObject(2, "A"), Lifespan(), "key",
                           (DetachedObject(3, "B"), sch.OBJECT))])
        self.assertTrue(result.done())
        value, = result.result()
        self.assertEqual("A", value.parent.path)
        self.assertEqual(3, value.value.id)

    def test_intersecting_already_complete(self):
        reply = self.client._get_values_intersecting.return_value = Future()
        reply.set_result([])
        result = self.trace.get_values_intersecting(AddressRange("ram", 0, 1))
        self.assertTrue(result.done())
        self.assertEqual([], result.result())

    def test_object_errors(self):
        for key, attr in [(1, "path"), ("A", "id")]:
            with self.subTest(key=key):
                reply = self.client._get_object.return_value = Future()
                result = getattr(self.trace.get_object(key), attr)
                error = ValueError("missing object")
                reply.set_exception(error)
                self.assertTrue(result.done())
                self.assertIs(error, result.exception())

    def test_cancelled_query(self):
        reply = self.client._get_values.return_value = Future()
        result = self.trace.get_values("*")
        reply.cancel()
        self.assertTrue(result.cancelled())

    def test_object_results(self):
        for key, attr, expected in [(1, "path", "A"), ("A", "id", 1)]:
            with self.subTest(key=key):
                reply = self.client._get_object.return_value = Future()
                result = getattr(self.trace.get_object(key), attr)
                reply.set_result(DetachedObject(1, "A"))
                self.assertTrue(result.done())
                self.assertEqual(expected, result.result())

    def test_conversion_error(self):
        reply = self.client._get_values.return_value = Future()
        result = self.trace.get_values("*")
        reply.set_result([(DetachedObject(2, "A"), Lifespan(), "key",
                           (42, sch.OBJECT))])
        self.assertTrue(result.done())
        self.assertIsInstance(result.exception(), ValueError)

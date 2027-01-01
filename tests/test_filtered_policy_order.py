# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

from unittest import IsolatedAsyncioTestCase, TestCase

import casbin
from casbin.persist.adapters import FilteredFileAdapter
from casbin.persist.adapters.asyncio import AsyncFileAdapter
from tests.test_enforcer import get_examples

PRIORITY_EXAMPLES = [
    ("subject_priority_model.conf", "subject_priority_policy.csv", ["jane", "data1", "read"], True),
    (
        "subject_priority_model_with_domain.conf",
        "subject_priority_policy_with_domain.csv",
        ["alice", "data1", "domain1", "write"],
        True,
    ),
    ("priority_model_explicit.conf", "priority_policy_explicit.csv", ["bob", "data2", "read"], False),
]


class Filter:
    def __init__(self, p=(), g=()):
        self.P = list(p)
        self.G = list(g)


class AsyncFilteredFileAdapter(AsyncFileAdapter):
    """loads the whole file as the filtered policy."""

    def is_filtered(self):
        return True

    async def load_filtered_policy(self, model, filter):
        await self.load_policy(model)


class TestFilteredPolicyOrder(TestCase):
    def test_filtered_policy_is_sorted_like_load_policy(self):
        for model, policy, request, expected in PRIORITY_EXAMPLES:
            for method in ("load_policy", "load_filtered_policy", "load_increment_filtered_policy"):
                with self.subTest(model=model, method=method):
                    e = casbin.Enforcer(get_examples(model), FilteredFileAdapter(get_examples(policy)))
                    e.clear_policy()
                    args = [] if method == "load_policy" else [Filter()]
                    getattr(e, method)(*args)
                    self.assertEqual(e.enforce(*request), expected)

    def test_increment_puts_new_rules_in_priority_order(self):
        adapter = FilteredFileAdapter(get_examples("priority_policy_explicit.csv"))
        e = casbin.Enforcer(get_examples("priority_model_explicit.conf"), adapter)

        e.load_filtered_policy(Filter(["10"], ["bob"]))
        self.assertTrue(e.enforce("bob", "data2", "read"))

        e.load_increment_filtered_policy(Filter(["1"], ["alice"]))
        self.assertFalse(e.enforce("bob", "data2", "read"))


class TestAsyncFilteredPolicyOrder(IsolatedAsyncioTestCase):
    async def test_filtered_policy_is_sorted_like_load_policy(self):
        for model, policy, request, expected in PRIORITY_EXAMPLES:
            for method in ("load_policy", "load_filtered_policy", "load_increment_filtered_policy"):
                with self.subTest(model=model, method=method):
                    e = casbin.AsyncEnforcer(get_examples(model), AsyncFilteredFileAdapter(get_examples(policy)))
                    args = [] if method == "load_policy" else [Filter()]
                    await getattr(e, method)(*args)
                    self.assertEqual(e.enforce(*request), expected)

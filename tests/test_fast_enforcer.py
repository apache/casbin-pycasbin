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

import gc
import os
import time
from typing import Sequence
from unittest import TestCase

import casbin
from casbin import FastPolicy
from casbin.model import FastModel, Model
from casbin.persist.adapters.string_adapter import StringAdapter


def get_examples(path):
    examples_path = os.path.split(os.path.realpath(__file__))[0] + "/../examples/"
    return os.path.abspath(examples_path + path)


class TestCaseBase(TestCase):
    def get_enforcer(self, model=None, adapter=None, cache_key_order: Sequence[int] = None):
        return casbin.FastEnforcer(
            model,
            adapter,
            cache_key_order=cache_key_order,
        )


class TestFastEnforcer(TestCaseBase):
    def test_performance(self) -> None:
        e1 = self.get_enforcer(
            get_examples("performance/rbac_with_pattern_large_scale_model.conf"),
            get_examples("performance/rbac_with_pattern_large_scale_policy.csv"),
        )
        e2 = self.get_enforcer(
            get_examples("performance/rbac_with_pattern_large_scale_model.conf"),
            get_examples("performance/rbac_with_pattern_large_scale_policy.csv"),
            [2, 1],
        )
        e1._matcher_index_disabled = True
        N = 5
        t_e1_list = []
        t_e2_list = []
        gc.disable()
        try:
            for _ in range(N):
                s_e1 = time.perf_counter()
                e1.enforce("alice", "data1", "read")
                t_e1_list.append(time.perf_counter() - s_e1)
                s_e2 = time.perf_counter()
                e2.enforce("alice", "data1", "read")
                t_e2_list.append(time.perf_counter() - s_e2)
        finally:
            gc.enable()
        avg_t_e1 = sum(t_e1_list) / N
        avg_t_e2 = sum(t_e2_list) / N
        assert avg_t_e1 > avg_t_e2 * 5

    def test_creates_proper_policy(self) -> None:
        e = self.get_enforcer(
            get_examples("basic_model.conf"),
            get_examples("basic_policy.csv"),
            [2, 1],
        )
        self.assertIsInstance(e.model.model["p"]["p"].policy, FastPolicy)

    def test_initializes_model(self) -> None:
        e = self.get_enforcer(
            get_examples("basic_model.conf"),
            get_examples("basic_policy.csv"),
            [2, 1],
        )
        self.assertEqual(
            list(e.model.model["p"]["p"].policy),
            [
                ["alice", "data1", "read"],
                ["bob", "data2", "write"],
            ],
        )

    def test_able_to_clear_policy(self) -> None:
        e = self.get_enforcer(
            get_examples("basic_model.conf"),
            get_examples("basic_policy.csv"),
            [2, 1],
        )

        e.clear_policy()

        self.assertIsInstance(e.model.model["p"]["p"].policy, FastPolicy)
        self.assertEqual(list(e.model.model["p"]["p"].policy), [])

    def test_able_to_enforce_rule(self) -> None:
        e = self.get_enforcer(
            get_examples("basic_model.conf"),
            get_examples("basic_policy.csv"),
            [2, 1],
        )

        self.assertTrue(e.enforce("alice", "data1", "read"))
        self.assertFalse(e.enforce("alice2", "data1", "read"))

    def test_able_to_enforce_after_removing_filtered_policy(self) -> None:
        for obj, alice_allowed in (("unknown", True), ("data1", False)):
            with self.subTest(obj=obj):
                e = self.get_enforcer(
                    get_examples("basic_model.conf"),
                    get_examples("basic_policy.csv"),
                    [2, 1],
                )

                e.remove_filtered_policy(1, obj)

                self.assertIsInstance(e.model.model["p"]["p"].policy, FastPolicy)
                self.assertEqual(e.enforce("alice", "data1", "read"), alice_allowed)
                self.assertTrue(e.enforce("bob", "data2", "write"))

    def test_able_to_enforce_after_updating_policy(self) -> None:
        e = self.get_enforcer(
            get_examples("basic_model.conf"),
            get_examples("basic_policy.csv"),
            [2, 1],
        )
        e.enable_auto_save(False)

        self.assertTrue(e.update_policy(["alice", "data1", "read"], ["alice", "data1", "write"]))
        self.assertTrue(
            e.update_policies(
                [["alice", "data1", "write"], ["bob", "data2", "write"]],
                [["bob", "data2", "write"], ["alice", "data1", "write"]],
            )
        )

        self.assertIsInstance(e.model.model["p"]["p"].policy, FastPolicy)
        self.assertFalse(e.enforce("alice", "data1", "read"))
        self.assertTrue(e.enforce("alice", "data1", "write"))
        self.assertTrue(e.enforce("bob", "data2", "write"))
        self.assertEqual(len(e.get_policy()), 2)

    def test_priority_models_enforce_like_enforcer(self) -> None:
        explicit_model = """
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, priority, eft

[role_definition]
g = _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act
"""
        explicit_policy = """
p, data1_deny_group, data1, read, 10, deny
p, data2_allow_group, data2, read, 10, allow
p, alice, data1, read, 1, allow
p, bob, data2, read, 1, deny
g, alice, data1_deny_group
g, bob, data2_allow_group
"""

        def explicit(model_class):
            m = model_class([1, 2]) if model_class is FastModel else model_class()
            m.load_model_from_text(explicit_model)
            return m, StringAdapter(explicit_policy)

        cases = {
            "explicit": (explicit, [["alice", "data1", "read", "0", "deny"], ["bob", "data2", "read", "20", "allow"]]),
            "implicit": (
                lambda c: (get_examples("priority_model.conf"), get_examples("priority_policy.csv")),
                [["alice", "data2", "read", "allow"], ["bob", "data2", "read", "allow"]],
            ),
            "subject": (
                lambda c: (get_examples("subject_priority_model.conf"), get_examples("subject_priority_policy.csv")),
                [["bob", "data1", "read", "allow"]],
            ),
        }
        requests = [(s, o, "read") for s in ("alice", "bob", "jane", "admin") for o in ("data1", "data2")]
        for name, (args, added) in cases.items():
            with self.subTest(model=name):
                e = casbin.Enforcer(*args(Model))
                fast = self.get_enforcer(*args(FastModel), [1, 2])
                for enforcer in (e, fast):
                    enforcer.enable_auto_save(False)
                    enforcer.add_policies(added)

                self.assertIsInstance(fast.model.model["p"]["p"].policy, FastPolicy)
                self.assertEqual(fast.get_policy(), e.get_policy())
                self.assertEqual([fast.enforce(*r) for r in requests], [e.enforce(*r) for r in requests])

    def test_loads_multiple_section_definitions(self) -> None:
        model_path = get_examples("rbac_with_resource_roles_model.conf")
        policy_path = get_examples("rbac_with_resource_roles_policy.csv")
        e = casbin.Enforcer(model_path, policy_path)
        fast = self.get_enforcer(model_path, policy_path, [2])

        self.assertEqual(set(fast.model["g"].keys()), {"g", "g2"})
        for sub in ("alice", "bob"):
            for obj in ("data1", "data2"):
                for act in ("read", "write"):
                    self.assertEqual(fast.enforce(sub, obj, act), e.enforce(sub, obj, act))
        self.assertTrue(fast.enforce("alice", "data2", "write"))

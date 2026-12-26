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

import random
from unittest import TestCase, mock

from casbin.model import Model, Policy
from tests.test_enforcer import get_examples


class TestPolicy(TestCase):
    def test_get_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]

        m.add_policy("p", "p", rule)

        self.assertTrue(m.get_policy("p", "p") == [rule])

    def test_get_policy_returns_copies(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]
        m.add_policy("p", "p", rule)

        returned = m.get_policy("p", "p")
        returned.append(["hacker", "domain1", "data1", "read"])
        returned[0][0] = "hacker"

        self.assertEqual(m.get_policy("p", "p"), [["admin", "domain1", "data1", "read"]])

    def test_get_filtered_policy_returns_copies(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]
        m.add_policy("p", "p", rule)

        returned = m.get_filtered_policy("p", "p", 0, "admin")
        returned[0][0] = "hacker"

        self.assertEqual(m.get_policy("p", "p"), [["admin", "domain1", "data1", "read"]])

    def test_has_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]
        m.add_policy("p", "p", rule)

        self.assertTrue(m.has_policy("p", "p", rule))

    def test_add_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]

        self.assertFalse(m.has_policy("p", "p", rule))

        m.add_policy("p", "p", rule)
        self.assertTrue(m.has_policy("p", "p", rule))

    def test_add_role_policy(self):
        m = Model()
        m.load_model(get_examples("rbac_model.conf"))

        p_rule1 = ["alice", "data1", "read"]
        m.add_policy("p", "p", p_rule1)
        self.assertTrue(m.has_policy("p", "p", p_rule1))

        p_rule2 = ["data2_admin", "data2", "read"]
        m.add_policy("p", "p", p_rule2)
        self.assertTrue(m.has_policy("p", "p", p_rule2))

        g_rule = ["alice", "data2_admin"]
        m.add_policy("g", "g", g_rule)
        self.assertTrue(m.has_policy("g", "g", g_rule))

        self.assertTrue(m.get_policy("p", "p") == [p_rule1, p_rule2])
        self.assertTrue(m.get_policy("g", "g") == [g_rule])

    def test_update_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        old_rule = ["admin", "domain1", "data1", "read"]
        new_rule = ["admin", "domain1", "data2", "read"]

        m.add_policy("p", "p", old_rule)
        self.assertTrue(m.has_policy("p", "p", old_rule))

        m.update_policy("p", "p", old_rule, new_rule)
        self.assertFalse(m.has_policy("p", "p", old_rule))
        self.assertTrue(m.has_policy("p", "p", new_rule))

        m = Model()
        m.load_model(get_examples("priority_model_explicit.conf"))

        old_rule = ["1", "admin", "data1", "read", "allow"]
        new_rule = ["1", "admin", "data2", "read", "allow"]

        m.add_policy("p", "p", old_rule)
        self.assertTrue(m.has_policy("p", "p", old_rule))

        m.update_policy("p", "p", old_rule, new_rule)
        self.assertFalse(m.has_policy("p", "p", old_rule))
        self.assertTrue(m.has_policy("p", "p", new_rule))

    def test_update_policies(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        old_rules = [
            ["admin", "domain1", "data1", "read"],
            ["admin", "domain1", "data2", "read"],
            ["admin", "domain1", "data3", "read"],
        ]
        new_rules = [
            ["admin", "domain1", "data4", "read"],
            ["admin", "domain1", "data5", "read"],
            ["admin", "domain1", "data6", "read"],
        ]

        m.add_policies("p", "p", old_rules)

        for old_rule in old_rules:
            self.assertTrue(m.has_policy("p", "p", old_rule))

        m.update_policies("p", "p", old_rules, new_rules)

        for old_rule in old_rules:
            self.assertFalse(m.has_policy("p", "p", old_rule))
        for new_rule in new_rules:
            self.assertTrue(m.has_policy("p", "p", new_rule))

        m = Model()
        m.load_model(get_examples("priority_model_explicit.conf"))

        old_rules = [
            ["1", "admin", "data1", "read", "allow"],
            ["1", "admin", "data2", "read", "allow"],
            ["1", "admin", "data3", "read", "allow"],
        ]
        new_rules = [
            ["1", "admin", "data4", "read", "allow"],
            ["1", "admin", "data5", "read", "allow"],
            ["1", "admin", "data6", "read", "allow"],
        ]

        m.add_policies("p", "p", old_rules)

        for old_rule in old_rules:
            self.assertTrue(m.has_policy("p", "p", old_rule))

        m.update_policies("p", "p", old_rules, new_rules)

        for old_rule in old_rules:
            self.assertFalse(m.has_policy("p", "p", old_rule))
        for new_rule in new_rules:
            self.assertTrue(m.has_policy("p", "p", new_rule))

    def test_update_policies_reusing_old_rules(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))
        rule_a = ["alice", "data1", "read"]
        rule_b = ["bob", "data2", "write"]
        m.add_policies("p", "p", [rule_a, rule_b])

        self.assertTrue(m.update_policies("p", "p", [rule_a, rule_b], [rule_b, rule_a]))
        self.assertEqual(m.get_policy("p", "p"), [rule_b, rule_a])

        self.assertFalse(m.update_policies("p", "p", [rule_a, rule_a], [["x", "y", "z"], ["u", "v", "w"]]))
        self.assertEqual(m.get_policy("p", "p"), [rule_b, rule_a])

        m = Model()
        m.load_model(get_examples("priority_model_explicit.conf"))
        old_rules = [["1", "admin", "data1", "read", "allow"], ["1", "admin", "data2", "read", "allow"]]
        m.add_policies("p", "p", old_rules)
        with self.assertRaises(Exception):
            m.update_policies(
                "p",
                "p",
                old_rules,
                [["1", "admin", "data3", "read", "allow"], ["2", "admin", "data4", "read", "allow"]],
            )
        self.assertEqual(m.get_policy("p", "p"), old_rules)

    def test_add_policies_bulk(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rules = [[f"user{i}", f"data{i}", "read"] for i in range(1000)]
        self.assertTrue(m.add_policies("p", "p", rules))
        self.assertEqual(m.get_policy("p", "p"), rules)
        self.assertEqual(m["p"]["p"].policy_map["user999,data999,read"], 999)

        self.assertFalse(m.add_policies("p", "p", [["new", "data", "read"], ["user0", "data0", "read"]]))
        self.assertEqual(len(m.get_policy("p", "p")), 1000)
        self.assertFalse(m.has_policy("p", "p", ["new", "data", "read"]))

        self.assertTrue(m.add_policies("p", "p", [["dup", "data", "read"], ["dup", "data", "read"]]))
        self.assertEqual(len(m.get_policy("p", "p")), 1001)
        self.assertTrue(m.has_policy("p", "p", ["dup", "data", "read"]))

    def test_add_policies_accepts_iterators(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rules = ([f"user{i}", f"data{i}", "read"] for i in range(3))
        self.assertTrue(m.add_policies("p", "p", rules))
        self.assertEqual(
            m.get_policy("p", "p"),
            [
                ["user0", "data0", "read"],
                ["user1", "data1", "read"],
                ["user2", "data2", "read"],
            ],
        )

    def test_add_policies_ex_bulk(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        m.add_policy("p", "p", ["user0", "data0", "read"])
        rules = [
            ["user0", "data0", "read"],
            ["user1", "data1", "read"],
            ["user1", "data1", "read"],
            ["user2", "data2", "read"],
        ]
        self.assertTrue(m.add_policies_ex("p", "p", rules))
        self.assertEqual(
            m.get_policy("p", "p"),
            [
                ["user0", "data0", "read"],
                ["user1", "data1", "read"],
                ["user2", "data2", "read"],
            ],
        )

        self.assertFalse(m.add_policies_ex("p", "p", [["user0", "data0", "read"]]))

    def test_add_policies_distinguishes_comma_in_rule(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        m.add_policy("p", "p", ["a,b", "read"])
        self.assertTrue(m.add_policies_ex("p", "p", [["a", "b", "read"]]))
        self.assertEqual(
            m.get_policy("p", "p"),
            [["a,b", "read"], ["a", "b", "read"]],
        )

    def test_add_policies_priority(self):
        rules = [
            ["2", "admin", "data2", "read", "allow"],
            ["1", "admin", "data1", "read", "allow"],
            ["3", "admin", "data3", "read", "allow"],
        ]

        sequential = Model()
        sequential.load_model(get_examples("priority_model_explicit.conf"))
        sequential.sort_policies_by_priority()
        for rule in rules:
            sequential.add_policy("p", "p", rule)

        bulk = Model()
        bulk.load_model(get_examples("priority_model_explicit.conf"))
        bulk.sort_policies_by_priority()
        self.assertTrue(bulk.add_policies("p", "p", rules))

        self.assertEqual(bulk.get_policy("p", "p"), sequential.get_policy("p", "p"))
        self.assertEqual(
            bulk.get_policy("p", "p"),
            [
                ["1", "admin", "data1", "read", "allow"],
                ["2", "admin", "data2", "read", "allow"],
                ["3", "admin", "data3", "read", "allow"],
            ],
        )

        self.assertTrue(
            bulk.add_policies_ex(
                "p",
                "p",
                [
                    ["2", "admin", "data2", "read", "allow"],
                    ["0", "admin", "data0", "read", "allow"],
                ],
            )
        )
        self.assertEqual(
            bulk.get_policy("p", "p"),
            [
                ["0", "admin", "data0", "read", "allow"],
                ["1", "admin", "data1", "read", "allow"],
                ["2", "admin", "data2", "read", "allow"],
                ["3", "admin", "data3", "read", "allow"],
            ],
        )

    def test_get_values_for_field_in_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))
        self.assertEqual(m.get_values_for_field_in_policy("p", "p", 0), [])

        m.add_policies("p", "p", [["bob", "data2", "read"], ["alice", "data1", "read"], ["bob", "data1", "write"]])

        # duplicates are removed and the first occurrence decides the order
        self.assertEqual(m.get_values_for_field_in_policy("p", "p", 0), ["bob", "alice"])
        self.assertEqual(m.get_values_for_field_in_policy("p", "p", 1), ["data2", "data1"])
        self.assertEqual(m.get_values_for_field_in_policy("p", "p", 2), ["read", "write"])
        self.assertEqual(m.get_values_for_field_in_policy("p", "p2", 0), [])
        self.assertEqual(m.get_values_for_field_in_policy("g", "g", 0), [])

    def test_get_values_for_field_in_policy_does_not_compare_all_values(self):
        comparisons = 0

        class CountingStr(str):
            __hash__ = str.__hash__

            def __eq__(self, other):
                nonlocal comparisons
                comparisons += 1
                return str.__eq__(self, other)

        m = Model()
        m.load_model(get_examples("basic_model.conf"))
        users = [CountingStr(f"user{i}") for i in range(200)]
        m.add_policies("p", "p", [[user, "data", "read"] for user in users])

        comparisons = 0
        values = m.get_values_for_field_in_policy("p", "p", 0)
        # comparing every pair of users would take 19,900 comparisons
        self.assertLess(comparisons, len(users))
        self.assertEqual(values, users)

    def test_remove_policy(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]
        m.add_policy("p", "p", rule)
        self.assertTrue(m.has_policy("p", "p", rule))

        m.remove_policy("p", "p", rule)
        self.assertFalse(m.has_policy("p", "p", rule))
        self.assertFalse(m.remove_policy("p", "p", rule))

    def test_has_policy_follows_policy_changes(self):
        m = Model()
        m.load_model(get_examples("basic_model.conf"))

        rule = ["admin", "data1", "read"]
        m["p"]["p"].policy.append(list(rule))
        m["p"]["p"].policy.append(list(rule))
        self.assertTrue(m.has_policy("p", "p", rule))

        self.assertFalse(m.remove_policy("p", "p", rule))
        self.assertTrue(m.has_policy("p", "p", rule))
        self.assertTrue(m.remove_policy("p", "p", rule))
        self.assertFalse(m.has_policy("p", "p", rule))

        m.add_policy("p", "p", rule)
        self.assertTrue(m.update_policy("p", "p", rule, ["bob", "data1", "read"]))
        self.assertFalse(m.has_policy("p", "p", rule))
        self.assertTrue(m.has_policy("p", "p", ["bob", "data1", "read"]))

        m.remove_filtered_policy("p", "p", 0, "bob")
        self.assertFalse(m.has_policy("p", "p", ["bob", "data1", "read"]))
        self.assertTrue(m.add_policy("p", "p", ["bob", "data1", "read"]))

    def test_remove_policies_matches_remove_policy_loop(self):
        rnd = random.Random(0)
        rules = [["u%d" % rnd.randrange(50), "r%d" % rnd.randrange(20)] for _ in range(300)]
        for _ in range(20):
            bulk, loop = Model(), Model()
            for m in (bulk, loop):
                m.load_model(get_examples("rbac_model.conf"))
                m.add_policies("g", "g", rules)
            victims = rnd.sample(bulk.get_policy("g", "g"), rnd.randrange(1, 60))
            with mock.patch.object(Policy, "has_policy", side_effect=AssertionError("took the slow loop")):
                self.assertTrue(bulk.remove_policies("g", "g", victims))
            for v in victims:
                self.assertTrue(loop.remove_policy("g", "g", v))
            self.assertEqual(bulk.get_policy("g", "g"), loop.get_policy("g", "g"))
            self.assertEqual(bulk["g"]["g"].policy_version, loop["g"]["g"].policy_version - len(victims) + 1)
            self.assertTrue(all(not bulk.has_policy("g", "g", v) for v in victims))
            self.assertTrue(bulk.add_policy("g", "g", victims[0]))

    @staticmethod
    def _removes(m, rules):
        """whether remove_policies reports success; the one-by-one loop raises ValueError on a stale index."""
        try:
            return m.remove_policies("g", "g", rules)
        except ValueError:
            return False

    def test_remove_policies_with_stale_index_falls_back_to_the_loop(self):
        m = Model()
        m.load_model(get_examples("rbac_model.conf"))
        m.add_policies("g", "g", [["a", "r1"], ["b", "r2"]])
        m["g"]["g"].policy[0][1] = "rX"  # an in-place edit the rule index cannot see

        self.assertFalse(self._removes(m, [["a", "r1"]]))
        self.assertEqual(m.get_policy("g", "g"), [["a", "rX"], ["b", "r2"]])

        # a duplicate made in place must not stand in for a missing rule
        m = Model()
        m.load_model(get_examples("rbac_model.conf"))
        m.add_policies("g", "g", [["a", "r1"], ["b", "r2"], ["c", "r3"]])
        m["g"]["g"].policy[1][:] = ["a", "r1"]
        self.assertFalse(self._removes(m, [["a", "r1"], ["b", "r2"]]))

        # an unhashable field made in place: the loop still removes by ==
        m = Model()
        m.load_model(get_examples("rbac_model.conf"))
        m.add_policies("g", "g", [["a", "r1"], ["b", "r2"]])
        m["g"]["g"].policy[1][1] = ["x"]
        self.assertTrue(m.remove_policies("g", "g", [["a", "r1"]]))
        self.assertEqual(m.get_policy("g", "g"), [["b", ["x"]]])

    def test_remove_filtered_policy(self):
        m = Model()
        m.load_model(get_examples("rbac_with_domains_model.conf"))

        rule = ["admin", "domain1", "data1", "read"]
        m.add_policy("p", "p", rule)

        res = m.remove_filtered_policy("p", "p", 1, "domain1", "data1")
        self.assertTrue(res)

        res = m.remove_filtered_policy("p", "p", 1, "domain1", "data1")
        self.assertFalse(res)

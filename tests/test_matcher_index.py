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

import os
import random
import shutil
import tempfile
from unittest import TestCase

import casbin
from casbin import util
from casbin.persist.adapters import FilteredFileAdapter
from casbin.persist.adapters.filtered_file_adapter import Filter
from casbin.matcher_index import split_top_level_conjuncts
from casbin.rbac.default_role_manager import (
    ConditionalDomainManager,
    ConditionalRoleManager,
    DomainManager,
    RoleManager,
)

REQUEST = """
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _
"""

DOMAINS = """
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act, eft

[role_definition]
g = _, _, _
"""

CASES = [
    (
        "rbac",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "deny",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "deny-override",
        REQUEST + """
[policy_effect]
e = !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "priority",
        REQUEST + """
[policy_effect]
e = priority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "priority-column",
        """
[request_definition]
r = sub, obj, act

[policy_definition]
p = priority, sub, obj, act, eft

[role_definition]
g = _, _
g2 = _, _

[policy_effect]
e = priority(p.eft) || deny

[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {"priority": True},
    ),
    (
        "subject-priority",
        REQUEST + """
[policy_effect]
e = subjectPriority(p.eft) || deny
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "resource-roles",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub) && g2(r.obj, p.obj) && r.act == p.act""",
        {},
    ),
    (
        "keymatch",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = (g(r.sub, p.sub) && keyMatch(r.obj, p.obj)) && regexMatch(r.act, p.act)""",
        {},
    ),
    (
        "python-and",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = keyMatch(r.obj, p.obj) and (g(r.sub, p.sub) and regexMatch(r.act, p.act))""",
        {},
    ),
    (
        "equality",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = p.sub == r.sub && r.obj == p.obj && r.act == p.act""",
        {},
    ),
    (
        "disjunction",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && r.obj == p.obj || r.sub == "u1\"""",
        {"indexed": False},
    ),
    (
        "python-or",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) and r.obj == p.obj or r.sub == "u1\"""",
        {"indexed": False},
    ),
    (
        "pattern",
        REQUEST + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub) && keyMatch(r.obj, p.obj) && r.act == p.act""",
        {"pattern": True},
    ),
    (
        "domains",
        DOMAINS + """
[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && r.obj == p.obj && r.act == p.act""",
        {"domains": True},
    ),
    (
        "domain-pattern",
        DOMAINS + """
[policy_effect]
e = some(where (p.eft == allow))
[matchers]
m = g(r.sub, p.sub, r.dom) && keyMatch(r.dom, p.dom) && r.obj == p.obj && r.act == p.act""",
        {"domains": True, "domain_pattern": True},
    ),
]


class TestMatcherIndex(TestCase):
    def test_matches_full_scan(self):
        for name, model_text, options in CASES:
            for seed in range(3):
                with self.subTest(case=name, seed=seed):
                    self._check_seed(model_text, seed, **options)

    def _check_seed(
        self, model_text, seed, indexed=True, pattern=False, domains=False, domain_pattern=False, priority=False
    ):
        m = casbin.Model()
        m.load_model_from_text(model_text)
        e = casbin.Enforcer(m)
        if pattern:
            e.add_named_matching_func("g", util.key_match)

        rnd = random.Random(seed)

        def pick(prefix, n):
            return "%s%d" % (prefix, rnd.randrange(n))

        def subject():
            if pattern and rnd.randrange(5) == 0:
                return "r*"
            if rnd.randrange(2) == 0:
                return pick("u", 30)
            return pick("r", 20)

        def domain():
            if domain_pattern and rnd.randrange(4) == 0:
                return "*"
            return pick("d", 3)

        effects = ["allow", "allow", "allow", "deny", "unknown"]
        acts = ["read", "write", "read|write"]

        rules = []
        for _ in range(150):
            obj = pick("o", 10)
            if rnd.randrange(4) == 0:
                obj = "/" + pick("o", 10) + "/*"
            if domains:
                rule = [subject(), domain(), pick("o", 10), acts[rnd.randrange(2)], rnd.choice(effects)]
            else:
                rule = [subject(), obj, rnd.choice(acts), rnd.choice(effects)]
            if priority:
                rule = [str(rnd.randrange(5))] + rule
            rules.append(rule)
        e.add_policies(rules)
        if priority:
            e.model.sort_policies_by_priority()

        links = []
        for _ in range(60):
            link = [subject(), pick("r", 20)]
            if domains:
                link.append(domain())
            links.append(link)
        e.add_grouping_policies(links)
        if not domains:
            e.add_named_grouping_policies("g2", [[pick("o", 10), pick("o", 10)] for _ in range(20)])

        index = e._matcher_index
        plan = index._analyze(e.model, e.model["m"]["m"].value, "r", "p")
        self.assertEqual(plan is not None, indexed)

        used = 0
        for _ in range(60):
            obj = pick("o", 10)
            if rnd.randrange(3) == 0:
                obj = "/" + pick("o", 10) + "/x"
            if domains:
                request = [subject(), pick("d", 3), obj, acts[rnd.randrange(2)]]
            else:
                request = [subject(), obj, acts[rnd.randrange(2)]]
            if rnd.randrange(10) == 0:
                request[0] = "nobody"

            e._matcher_index_disabled = True
            want = self._enforce_ex(e, request)
            e._matcher_index_disabled = False
            got = self._enforce_ex(e, request)
            self.assertEqual(want, got, "seed %d, request %s" % (seed, request))
            if index.candidates(e.model, e.model["m"]["m"].value, "r", "p", request) is not None:
                used += 1

            if not pattern and rnd.randrange(10) == 0:
                e.remove_grouping_policy(*rnd.choice(links))
            if rnd.randrange(10) == 0:
                e.remove_policy(*rnd.choice(rules))

        self.assertEqual(used > 0, indexed)

    @staticmethod
    def _enforce_ex(e, request):
        try:
            result, explain = e.enforce_ex(*request)
            return result, list(explain)
        except Exception as err:
            return repr(err)

    def test_policy_changes_invalidate_index(self):
        model = casbin.Model()
        model.load_model_from_text(CASES[1][1])
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "policy.csv")
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for i in range(40):
                f.write("p, r%d, o%d, read, allow\n" % (i % 8, i))
            f.write("p, r1, o2, read, deny\n")
            f.write("g, u1, r1\ng, u2, r2\n")

        e = casbin.DistributedEnforcer(model, FilteredFileAdapter(path))
        e.load_policy()
        inner = e._e
        inner.enable_auto_save(False)
        requests = [["u%d" % (i % 4), "o%d" % (i % 41), "read"] for i in range(41)]

        def check():
            for request in requests:
                inner._matcher_index_disabled = True
                want = self._enforce_ex(inner, request)
                inner._matcher_index_disabled = False
                self.assertEqual(want, self._enforce_ex(inner, request), request)
            self.assertIsNotNone(
                inner._matcher_index.candidates(inner.model, inner.model["m"]["m"].value, "r", "p", requests[0])
            )

        check()
        e.add_policy("r1", "o3", "read", "deny")
        check()
        inner.update_policy(["r1", "o9", "read", "allow"], ["r2", "o9", "read", "allow"])
        check()
        e.remove_filtered_policy(1, "o17")
        check()
        e.add_grouping_policy("u3", "r1")
        check()
        e.add_policy_self(False, "p", "p", [["u3", "o12", "read", "deny"]])
        check()
        e.update_policy_self(False, "p", "p", ["r2", "o10", "read", "allow"], ["r3", "o10", "read", "allow"])
        check()
        e.remove_policy_self(False, "p", "p", [["r0", "o8", "read", "allow"]])
        check()
        e.remove_filtered_policy_self(False, "p", "p", 0, "r4")
        check()
        e.clear_policy_self(False)
        e.add_policies([["r1", "o%d" % i, "read", "allow"] for i in range(20)])
        e.add_grouping_policy("u1", "r1")
        check()
        e.load_policy()
        check()
        f = Filter()
        f.P = ["r1"]
        f.G = ["u1"]
        e.load_filtered_policy(f)
        check()
        e.clear_policy()
        e.add_policies([["r2", "o%d" % i, "read", "allow"] for i in range(20)])
        e.add_grouping_policy("u2", "r2")
        check()

    def test_linked_roles(self):
        rm = RoleManager(3)
        rm.add_link("u1", "r1")
        rm.add_link("r1", "r2")
        rm.add_link("r2", "r3")
        rm.add_link("u2", "r1")
        self.assertEqual(rm.get_linked_roles("u1"), ["u1", "r1", "r2"])
        self.assertEqual(rm.get_linked_roles("nobody"), ["nobody"])
        self.assertNotIn("nobody", rm.all_roles)
        for name in ["u1", "r1", "r2", "r3", "nobody"]:
            self.assertEqual(rm.has_link("u1", name), name in rm.get_linked_roles("u1"))

        dm = DomainManager(10)
        dm.add_link("u1", "r1", "d1")
        dm.add_link("r1", "r2", "d1")
        dm.add_link("u1", "r3", "d2")
        self.assertEqual(dm.get_linked_roles("u1", "d1"), ["u1", "r1", "r2"])
        self.assertEqual(dm.get_linked_roles("u1", "d3"), ["u1"])

        rm.add_matching_func(util.key_match)
        self.assertIsNone(rm.get_linked_roles("u1"))
        dm.add_matching_func(util.key_match)
        self.assertIsNone(dm.get_linked_roles("u1", "d1"))
        self.assertIsNone(ConditionalRoleManager(10).get_linked_roles("u1"))
        self.assertIsNone(ConditionalDomainManager(10).get_linked_roles("u1", "d1"))

    def test_tiny_policy_is_not_indexed(self):
        examples = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "examples")
        e = casbin.Enforcer(os.path.join(examples, "rbac_model.conf"), os.path.join(examples, "rbac_policy.csv"))
        self.assertTrue(e.enforce("alice", "data2", "read"))
        self.assertEqual(e._matcher_index._plans, {})

    def test_split_top_level_conjuncts(self):
        cases = [
            ("g(r_sub, p_sub) && r_obj == p_obj", ["g(r_sub, p_sub)", "r_obj == p_obj"]),
            ('(a && b) && keyMatch(r_obj, "x&&y")', ["(a && b)", 'keyMatch(r_obj, "x&&y")']),
            ("a and b and(c)", ["a", "b", "(c)"]),
            ("r_order == p_order and r_android == p_brand", ["r_order == p_order", "r_android == p_brand"]),
            ("a && b || c", None),
            ("a and b or c", None),
            ("a if b else c", None),
            ("a ? b : c", None),
            ('a && "x||y"', ["a", '"x||y"']),
            ("a && (b || c)", ["a", "(b || c)"]),
        ]
        for exp, want in cases:
            self.assertEqual(split_top_level_conjuncts(exp), want, exp)

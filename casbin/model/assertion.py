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

import copy
import logging

from casbin.model.policy_op import PolicyOp


class _RuleCounts(dict):
    def __init__(self, counts, non_lists):
        super().__init__(counts)
        self.non_lists = non_lists
        self.broken = False

    def add(self, rule):
        try:
            key = tuple(rule)
            self[key] = self.get(key, 0) + 1
        except TypeError:
            self.broken = True
            return
        if not isinstance(rule, list):
            self.non_lists += 1

    def discard(self, rule):
        try:
            key = tuple(rule)
            count = self.get(key, 0)
            if count <= 1:
                self.pop(key, None)
            else:
                self[key] = count - 1
        except TypeError:
            self.broken = True
            return
        if not isinstance(rule, list):
            self.non_lists -= 1


class Assertion:
    def __init__(self):
        self.logger = logging.getLogger("casbin.policy")
        self.key = ""
        self.value = ""
        self.tokens = []
        self.params_tokens = []
        self.policy = []
        self.policy_version = 0
        self.rm = None
        self.cond_rm = None
        self.priority_index: int = -1
        self.policy_map: dict = {}
        self.field_index_map: dict = {}
        self._rule_index = None

    def rule_counts(self):
        """returns a dict from tuple(rule) to its number of occurrences in policy,
        or None when policy is not a plain list.

        The dict is rebuilt when policy was replaced, resized or its version changed;
        callers that change policy keep it current with commit_rule_counts.
        """
        policy = self.policy
        if not isinstance(policy, list):
            return None
        index = self._rule_index
        if index is not None and index[0] is policy and index[1] == self.policy_version and index[2] == len(policy):
            return index[3]

        counts = {}
        non_lists = 0
        try:
            for rule in policy:
                key = tuple(rule)
                counts[key] = counts.get(key, 0) + 1
                if not isinstance(rule, list):
                    non_lists += 1
        except TypeError:
            self._rule_index = None
            return None
        counts = _RuleCounts(counts, non_lists)
        self._rule_index = (policy, self.policy_version, len(policy), counts)
        return counts

    def commit_rule_counts(self, counts):
        if counts is None or counts.broken:
            self._rule_index = None
        else:
            self._rule_index = (self.policy, self.policy_version, len(self.policy), counts)

    def has_rule(self, rule):
        if isinstance(rule, list):
            counts = self.rule_counts()
            if counts is not None and counts.non_lists == 0:
                try:
                    return tuple(rule) in counts
                except TypeError:
                    pass
        return rule in self.policy

    def build_role_links(self, rm):
        self.rm = rm
        count = self.value.count("_")
        if count < 2:
            raise RuntimeError('the number of "_" in role definition should be at least 2')

        for rule in self.policy:
            if len(rule) < count:
                raise RuntimeError("grouping policy elements do not meet role definition")
            if len(rule) > count:
                rule = rule[:count]

            self.rm.add_link(*rule[:count])

        self.logger.debug(f"Role links for: {self.key}")
        self.rm.print_roles()

    def build_incremental_role_links(self, rm, op, rules):
        self.rm = rm
        count = self.value.count("_")
        if count < 2:
            raise RuntimeError('the number of "_" in role definition should be at least 2')
        for rule in rules:
            if len(rule) < count:
                raise TypeError("grouping policy elements do not meet role definition")
            if len(rule) > count:
                rule = rule[:count]
            if op == PolicyOp.Policy_add:
                rm.add_link(rule[0], rule[1], *rule[2:])
            elif op == PolicyOp.Policy_remove:
                rm.delete_link(rule[0], rule[1], *rule[2:])
            else:
                raise TypeError("Invalid operation: " + str(op))

    def build_incremental_conditional_role_links(self, cond_rm, op, rules):
        self.cond_rm = cond_rm
        count = self.value.count("_")
        if count < 2:
            raise RuntimeError('the number of "_" in role definition should be at least 2')

        for rule in rules:
            if len(rule) < count:
                raise TypeError("grouping policy elements do not meet role definition")
            if len(rule) > count:
                rule = rule[:count]

            domain_rule = rule[2 : len(self.tokens)]

            if op == PolicyOp.Policy_add:
                self.add_conditional_role_link(rule, domain_rule)
            elif op == PolicyOp.Policy_remove:
                self.cond_rm.delete_link(rule[0], rule[1], *rule[2:])
            else:
                raise TypeError("Invalid operation: " + str(op))

    def build_conditional_role_links(self, cond_rm):
        self.cond_rm = cond_rm
        count = self.value.count("_")
        if count < 2:
            raise RuntimeError('the number of "_" in role definition should be at least 2')
        for rule in self.policy:
            if len(rule) < count:
                raise TypeError("grouping policy elements do not meet role definition")
            if len(rule) > count:
                rule = rule[:count]

            domain_rule = rule[2 : len(self.tokens)]

            self.add_conditional_role_link(rule, domain_rule)

    def add_conditional_role_link(self, rule, domain_rule):
        if not domain_rule:
            self.cond_rm.add_link(rule[0], rule[1])
            self.cond_rm.set_link_condition_func_params(rule[0], rule[1], *rule[len(self.tokens) :])
        else:
            domain = domain_rule[0]
            self.cond_rm.add_link(rule[0], rule[1], domain)
            self.cond_rm.set_domain_link_condition_func_params(rule[0], rule[1], domain, *rule[len(self.tokens) :])

    def __deepcopy__(self, memo):
        """Custom deepcopy implementation that copies policy data only,
        sharing rm and cond_rm by reference instead of cloning them.

        The role managers are live, shared, cyclic object graphs: deep-copying them
        races with concurrent add_link() calls from another thread (as happens when a
        watcher reloads the policy), and the copy is discarded by build_role_links()
        anyway. This matches casbin-go, whose Assertion.copy() also carries RM and
        CondRM over by reference.
        """
        cls = self.__class__
        result = cls.__new__(cls)
        memo[id(self)] = result
        for k, v in self.__dict__.items():
            if k in ("rm", "cond_rm"):
                setattr(result, k, v)
            else:
                setattr(result, k, copy.deepcopy(v, memo))
        return result

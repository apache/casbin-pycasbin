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

import logging
from casbin.util import util

DEFAULT_SEP = ","


class Policy:
    def __init__(self):
        self.logger = logging.getLogger("casbin.policy")
        self.model = {}

    def __getitem__(self, item):
        return self.model.get(item)

    def __setitem__(self, key, value):
        self.model[key] = value

    def keys(self):
        return self.model.keys()

    def values(self):
        return self.model.values()

    def items(self):
        return self.model.items()

    def build_role_links(self, rm_map):
        """initializes the roles in RBAC."""

        if "g" not in self.keys():
            return

        for ptype, ast in self["g"].items():
            rm = rm_map.get(ptype)
            if rm:
                ast.build_role_links(rm)

    def build_incremental_role_links(self, rm, op, sec, ptype, rules):
        if sec == "g":
            self[sec].get(ptype).build_incremental_role_links(rm, op, rules)

    def build_incremental_conditional_role_links(self, cond_rm, op, sec, ptype, rules):
        if sec == "g":
            return self[sec].get(ptype).build_incremental_conditional_role_links(cond_rm, op, rules)
        return None

    def build_conditional_role_links(self, cond_rm_map):
        if "g" not in self.keys():
            return
        self.print_policy()
        for ptype, ast in self["g"].items():
            cond_rm = cond_rm_map.get(ptype)
            if cond_rm:
                ast.build_conditional_role_links(cond_rm)

    def print_policy(self):
        """Logs the policy at debug level."""

        self.logger.debug("Policy:")
        for sec in ["p", "g"]:
            if sec not in self.keys():
                continue

            for key, ast in self[sec].items():
                self.logger.debug(f"{key} : {ast.value} : {ast.policy}")

    def clear_policy(self):
        """clears all current policy."""

        for sec in ["p", "g"]:
            if sec not in self.keys():
                continue

            for key in self[sec].keys():
                self[sec][key].policy = []
                self[sec][key].policy_version += 1

    def get_policy(self, sec, ptype):
        """gets all rules in a policy.

        The returned rules are shallow copies, so that mutating them does not
        corrupt the internal policy storage.
        """

        return [rule[:] for rule in self[sec][ptype].policy]

    def get_filtered_policy(self, sec, ptype, field_index, *field_values):
        """gets rules based on field filters from a policy.

        The returned rules are shallow copies, so that mutating them does not
        corrupt the internal policy storage.
        """
        return [
            rule[:]
            for rule in self[sec][ptype].policy
            if all(
                (callable(value) and value(rule[field_index + i])) or (value == "" or rule[field_index + i] == value)
                for i, value in enumerate(field_values)
            )
        ]

    def has_policy(self, sec, ptype, rule):
        """determines whether a model has the specified policy rule."""
        if sec not in self.keys():
            return False
        if ptype not in self[sec]:
            return False

        return self[sec][ptype].has_rule(rule)

    def add_policy(self, sec, ptype, rule):
        """adds a policy rule to the model."""
        assertion = self[sec][ptype]
        if self.has_policy(sec, ptype, rule):
            return False
        counts = assertion.rule_counts()
        # a policy that is not a list is reordered as a list and written back
        reorder = sec == "p" and assertion.priority_index >= 0 and not isinstance(assertion.policy, list)
        policy = list(assertion.policy) if reorder else assertion.policy
        policy.append(rule)
        if counts is not None:
            counts.add(rule)

        if sec == "p" and assertion.priority_index >= 0:
            try:
                idx_insert = int(rule[assertion.priority_index])

                i = len(policy) - 1
                for i in range(i, 0, -1):
                    try:
                        idx = int(policy[i - 1][assertion.priority_index])
                    except Exception as e:
                        print(e)

                    if idx > idx_insert:
                        tmp = policy[i]
                        policy[i] = policy[i - 1]
                        policy[i - 1] = tmp
                    else:
                        break

                assertion.policy_map[DEFAULT_SEP.join(rule)] = i

            except Exception as e:
                print(e)
            if reorder:
                assertion.policy[:] = policy

        assertion.policy_map[DEFAULT_SEP.join(rule)] = len(assertion.policy) - 1
        assertion.policy_version += 1
        assertion.commit_rule_counts(counts)
        return True

    def add_policies(self, sec, ptype, rules):
        """adds policy rules to the model in one pass.

        Adapters loading many rules should use this instead of calling add_policy in a loop.
        """
        assertion = self[sec][ptype]
        rules = list(rules)
        policy_keys = self._policy_keys(assertion)

        for rule in rules:
            if tuple(rule) in policy_keys:
                return False

        if sec == "p" and assertion.priority_index >= 0:
            for rule in rules:
                self.add_policy(sec, ptype, rule)
            return True

        self._append_policies(assertion, rules, policy_keys)
        return True

    def add_policies_ex(self, sec, ptype, rules):
        """
        add_policies_ex adds authorization rules to the current policy.
        If the rule already exists, the rule will not be added.
        But unlike add_policies, other non-existent rules are added instead of returning false directly.
        """
        assertion = self[sec][ptype]
        rules = list(rules)

        if sec == "p" and assertion.priority_index >= 0:
            policy_keys = {tuple(rule) for rule in assertion.policy}
            rules_added = False
            for rule in rules:
                key = tuple(rule)
                if key in policy_keys:
                    continue
                self.add_policy(sec, ptype, rule)
                policy_keys.add(key)
                rules_added = True
            return rules_added

        policy_keys = self._policy_keys(assertion)

        return self._append_policies(assertion, rules, policy_keys)

    @staticmethod
    def _policy_keys(assertion):
        counts = assertion.rule_counts()
        if counts is None:
            return {tuple(rule) for rule in assertion.policy}
        return counts

    @staticmethod
    def _append_policies(assertion, rules, policy_keys):
        counts = policy_keys if isinstance(policy_keys, dict) else None
        rules_added = False
        for rule in rules:
            key = tuple(rule)
            if key in policy_keys:
                continue
            if counts is not None:
                counts.add(rule)
            else:
                policy_keys.add(key)
            assertion.policy.append(rule)
            assertion.policy_map[DEFAULT_SEP.join(rule)] = len(assertion.policy) - 1
            rules_added = True
        if rules_added:
            assertion.policy_version += 1
            assertion.commit_rule_counts(counts)
        return rules_added

    def update_policy(self, sec, ptype, old_rule, new_rule):
        """update a policy rule from the model."""

        if sec not in self.keys():
            return False
        if ptype not in self[sec]:
            return False

        ast = self[sec][ptype]

        if not ast.has_rule(old_rule):
            return False
        rule_index = ast.policy.index(old_rule)

        if "p_priority" in ast.tokens:
            priority_index = ast.tokens.index("p_priority")
            if old_rule[priority_index] != new_rule[priority_index]:
                raise Exception("New rule should have the same priority with old rule.")

        counts = ast.rule_counts()
        ast.policy[rule_index] = new_rule
        if counts is not None:
            counts.discard(old_rule)
            counts.add(new_rule)
        ast.policy_version += 1
        ast.commit_rule_counts(counts)
        return True

    def update_policies(self, sec, ptype, old_rules, new_rules):
        """update policy rules from the model."""

        if sec not in self.keys():
            return False
        if ptype not in self[sec]:
            return False
        if len(old_rules) != len(new_rules):
            return False

        ast = self[sec][ptype]
        old_rules_index = []

        # resolve and check all rules before writing, since new_rules may reuse old_rules
        for old_rule in old_rules:
            if old_rule not in ast.policy:
                return False
            index = ast.policy.index(old_rule)
            if index in old_rules_index:
                return False
            old_rules_index.append(index)

        if "p_priority" in ast.tokens:
            priority_index = ast.tokens.index("p_priority")
            for old_rule, new_rule in zip(old_rules, new_rules):
                if old_rule[priority_index] != new_rule[priority_index]:
                    raise Exception("New rule should have the same priority with old rule.")

        policy = list(ast.policy)
        for idx, new_rule in zip(old_rules_index, new_rules):
            policy[idx] = new_rule
        ast.policy[:] = policy

        ast.policy_version += 1
        return True

    def remove_policy(self, sec, ptype, rule):
        """removes a policy rule from the model."""
        if not self.has_policy(sec, ptype, rule):
            return False

        assertion = self[sec][ptype]
        counts = assertion.rule_counts()
        assertion.policy.remove(rule)
        if counts is not None:
            counts.discard(rule)
        assertion.policy_version += 1
        assertion.commit_rule_counts(counts)

        return not assertion.has_rule(rule)

    def remove_policies(self, sec, ptype, rules):
        """RemovePolicies removes policy rules from the model."""

        if sec not in self.keys() or ptype not in self[sec]:
            return False
        assertion = self[sec][ptype]
        counts = assertion.rule_counts()
        rules = list(rules)
        if self._remove_unique_rules(assertion, counts, rules):
            return True
        for rule in rules:
            if not self.has_policy(sec, ptype, rule):
                return False
            assertion.policy.remove(rule)
            if counts is not None:
                counts.discard(rule)
                assertion.commit_rule_counts(counts)
            if assertion.has_rule(rule):
                return False

        assertion.policy_version += 1
        assertion.commit_rule_counts(counts)
        return True

    @staticmethod
    def _remove_unique_rules(assertion, counts, rules):
        """removes rules in one pass when that ends exactly as the one-by-one loop in remove_policies would:
        every rule is a list that is requested once and stored once. Returns False, changing nothing, otherwise.
        """
        if counts is None or counts.non_lists or not all(isinstance(rule, list) for rule in rules):
            return False
        try:
            keys = {tuple(rule) for rule in rules}
            if len(keys) != len(rules) or any(counts.get(key) != 1 for key in keys):
                return False
            # check the list itself too: the index goes stale when a stored rule is edited in place
            kept, found = [], set()
            for rule in assertion.policy:
                key = tuple(rule)
                if key not in keys:
                    kept.append(rule)
                elif key in found or not isinstance(rule, list):
                    return False
                else:
                    found.add(key)
        except TypeError:  # an unhashable field: the index cannot answer
            return False
        if len(found) != len(keys):
            return False
        assertion.policy[:] = kept
        for rule in rules:
            counts.discard(rule)
        assertion.policy_version += 1
        assertion.commit_rule_counts(counts)
        return True

    def remove_policies_with_effected(self, sec, ptype, rules):
        effected = []
        for rule in rules:
            if self.has_policy(sec, ptype, rule):
                effected.append(rule)
                self.remove_policy(sec, ptype, rule)

        return effected

    def remove_filtered_policy_returns_effects(self, sec, ptype, field_index, *field_values):
        """
        remove_filtered_policy_returns_effects removes policy rules based on field filters from the model.
        """
        tmp = []
        effects = []

        if len(field_values) == 0:
            return []
        if sec not in self.keys():
            return []
        if ptype not in self[sec]:
            return []

        for rule in self[sec][ptype].policy:
            if all(value == "" or rule[field_index + i] == value for i, value in enumerate(field_values)):
                effects.append(rule)
            else:
                tmp.append(rule)

        if effects:
            self[sec][ptype].policy[:] = tmp
            self[sec][ptype].policy_version += 1

        return effects

    def remove_filtered_policy(self, sec, ptype, field_index, *field_values):
        """removes policy rules based on field filters from the model."""
        tmp = []
        res = False

        if sec not in self.keys():
            return res
        if ptype not in self[sec]:
            return res

        for rule in self[sec][ptype].policy:
            if all(value == "" or rule[field_index + i] == value for i, value in enumerate(field_values)):
                res = True
            else:
                tmp.append(rule)

        if res:
            self[sec][ptype].policy[:] = tmp
            self[sec][ptype].policy_version += 1

        return res

    def get_values_for_field_in_policy(self, sec, ptype, field_index):
        """gets all values for a field for all rules in a policy, duplicated values are removed."""
        values = []
        if sec not in self.keys():
            return values
        if ptype not in self[sec]:
            return values

        return util.array_remove_duplicates(rule[field_index] for rule in self[sec][ptype].policy)

    def get_values_for_field_in_policy_all_types_by_name(self, sec, field):
        """gets all values for a field for all rules in a policy of all ptypes, duplicated values are removed."""
        values = []
        if sec not in self.keys():
            return values

        for ptype in self[sec]:
            index = self.get_field_index(ptype, field)
            value = self.get_values_for_field_in_policy(sec, ptype, index)
            values.extend(value)

        values = util.array_remove_duplicates(values)

        return values

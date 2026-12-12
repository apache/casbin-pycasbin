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

import re
import threading
from collections import namedtuple

from casbin.rbac.default_role_manager import RoleManager, DomainManager

_CALL_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*"
    r"""(?:,\s*("[^"\\]*"|'[^'\\]*'|[A-Za-z0-9_]+)\s*)?\)"""
)
_EQUAL_RE = re.compile(r"([A-Za-z0-9_]+)\s*==\s*([A-Za-z0-9_]+)")

_REJECTED_WORDS = frozenset(("or", "if", "else", "lambda"))

# The smallest policy that is filtered through the matcher index; scanning
# fewer rules costs less than finding the candidates.
MIN_INDEXED_POLICY_SIZE = 16

# A top-level conjunct of the matcher that can only be true for rules whose
# policy field holds one of a known set of names: g(r_x, p_y[, domain]) holds
# only for p_y in the roles linked to r_x, and r_x == p_y only for p_y equal
# to r_x.
_Term = namedtuple("_Term", ["g_name", "request_index", "policy_index", "domain_request", "domain_literal"])


class _ValueIndex:
    """maps the value of one policy field to the positions of the rules that hold it, in policy order."""

    __slots__ = ("assertion", "policy", "version", "length", "buckets")

    def __init__(self, assertion, policy, version, length, buckets):
        self.assertion = assertion
        self.policy = policy
        self.version = version
        self.length = length
        self.buckets = buckets

    def is_current(self, assertion):
        return (
            self.assertion is assertion
            and self.policy is assertion.policy
            and self.version == assertion.policy_version
            and self.length == len(assertion.policy)
        )


def split_top_level_conjuncts(exp):
    """splits exp at the && and "and" operators outside brackets and string literals.
    It returns None when another operator with a lower precedence appears at the top level."""
    conjuncts = []
    depth = 0
    start = 0
    i = 0
    n = len(exp)
    while i < n:
        c = exp[i]
        if c == '"' or c == "'":
            j = i + 1
            while j < n and exp[j] != c:
                if exp[j] == "\\":
                    j += 1
                j += 1
            if j >= n:
                return None
            i = j
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth < 0:
                return None
        elif c == "&":
            if depth == 0 and i + 1 < n and exp[i + 1] == "&":
                conjuncts.append(exp[start:i].strip())
                i += 1
                start = i + 1
        elif c == "|":
            if depth == 0 and i + 1 < n and exp[i + 1] == "|":
                return None
        elif c == "?" or c == ":":
            if depth == 0:
                return None
        elif c.isalpha() or c == "_":
            j = i + 1
            while j < n and (exp[j].isalnum() or exp[j] == "_"):
                j += 1
            if depth == 0:
                word = exp[i:j]
                if word == "and":
                    conjuncts.append(exp[start:i].strip())
                    start = j
                elif word in _REJECTED_WORDS:
                    return None
            i = j - 1
        i += 1
    if depth != 0:
        return None
    conjuncts.append(exp[start:].strip())
    return conjuncts


def trim_outer_parentheses(s):
    """removes parentheses that enclose the whole expression."""
    while len(s) >= 2 and s[0] == "(" and s[-1] == ")":
        depth = 0
        for i in range(len(s) - 1):
            if s[i] == "(":
                depth += 1
            elif s[i] == ")":
                depth -= 1
            if depth == 0:
                return s
        s = s[1:-1].strip()
    return s


def _index_of(tokens, token):
    try:
        return tokens.index(token)
    except ValueError:
        return -1


class MatcherIndex:
    """finds the policy rules that the matcher can match for a request, so that enforce()
    evaluates only those instead of every rule."""

    def __init__(self):
        self._lock = threading.Lock()
        self._plans = {}
        self._value_indexes = {}

    def reset(self):
        self._plans = {}
        self._value_indexes = {}

    def candidates(self, model, exp_string, rtype, ptype, rvals):
        """returns, in policy order, the positions of the rules that the matcher can match for
        rvals. It returns None when every rule has to be evaluated."""
        key = (exp_string, rtype, ptype)
        plans = self._plans
        if key in plans:
            plan = plans[key]
        else:
            plan = self._analyze(model, exp_string, rtype, ptype)
            plans[key] = plan
        if plan is None:
            return None

        assertion = model["p"][ptype]
        if not isinstance(assertion.policy, list):
            return None

        best_index = None
        best_names = None
        best_count = -1
        for term in plan:
            if term.request_index >= len(rvals):
                continue
            name = rvals[term.request_index]
            if not isinstance(name, str):
                continue

            names = self._linked_names(model, term, name, rvals)
            if names is None:
                continue

            index = self._value_index(ptype, term.policy_index, assertion)
            if index is None:
                return None
            buckets = index.buckets
            count = 0
            for n in names:
                bucket = buckets.get(n)
                if bucket is not None:
                    count += len(bucket)
            if best_count == -1 or count < best_count:
                best_index, best_names, best_count = index, names, count
            if best_count == 0:
                break

        if best_count == -1:
            return None
        lists = [best_index.buckets[n] for n in best_names if n in best_index.buckets]
        if not lists:
            return []
        if len(lists) == 1:
            return lists[0]
        return sorted(i for bucket in lists for i in bucket)

    def _analyze(self, model, exp_string, rtype, ptype):
        r_assertion = model["r"].get(rtype) if "r" in model.keys() else None
        p_assertion = model["p"].get(ptype) if "p" in model.keys() else None
        if r_assertion is None or p_assertion is None:
            return None
        conjuncts = split_top_level_conjuncts(exp_string)
        if conjuncts is None:
            return None

        g_names = model["g"].keys() if "g" in model.keys() else ()
        r_tokens = r_assertion.tokens
        p_tokens = p_assertion.tokens
        terms = []
        i = 0
        while i < len(conjuncts):
            conjunct = trim_outer_parentheses(conjuncts[i])
            i += 1
            inner = split_top_level_conjuncts(conjunct)
            if inner is not None and len(inner) > 1:
                conjuncts.extend(inner)
                continue

            m = _CALL_RE.fullmatch(conjunct)
            if m is not None:
                term = self._parse_call(m, g_names, r_tokens, p_tokens)
                if term is not None:
                    terms.append(term)
                continue

            m = _EQUAL_RE.fullmatch(conjunct)
            if m is not None:
                left, right = m.group(1), m.group(2)
                request_index = _index_of(r_tokens, left)
                policy_index = _index_of(p_tokens, right)
                if request_index == -1 or policy_index == -1:
                    request_index = _index_of(r_tokens, right)
                    policy_index = _index_of(p_tokens, left)
                if request_index == -1 or policy_index == -1:
                    continue
                terms.append(_Term(None, request_index, policy_index, -1, None))

        return tuple(terms) if terms else None

    @staticmethod
    def _parse_call(m, g_names, r_tokens, p_tokens):
        g_name = m.group(1)
        request_index = _index_of(r_tokens, m.group(2))
        policy_index = _index_of(p_tokens, m.group(3))
        if g_name not in g_names or request_index == -1 or policy_index == -1:
            return None
        domain = m.group(4)
        if domain is None:
            return _Term(g_name, request_index, policy_index, -1, None)
        if domain[0] == '"' or domain[0] == "'":
            return _Term(g_name, request_index, policy_index, -1, domain[1:-1])
        domain_request = _index_of(r_tokens, domain)
        if domain_request == -1:
            return None
        return _Term(g_name, request_index, policy_index, domain_request, None)

    @staticmethod
    def _linked_names(model, term, name, rvals):
        """returns the policy values for which the term can be true, or None when unknown."""
        if term.g_name is None:
            return (name,)

        assertion = model["g"].get(term.g_name)
        if assertion is None or assertion.cond_rm is not None:
            return None
        rm = assertion.rm
        if type(rm) is not RoleManager and type(rm) is not DomainManager:
            return None
        if term.domain_request != -1:
            if term.domain_request >= len(rvals):
                return None
            domain = rvals[term.domain_request]
            if not isinstance(domain, str):
                return None
            return rm.get_linked_roles(name, domain)
        if term.domain_literal is not None:
            return rm.get_linked_roles(name, term.domain_literal)
        return rm.get_linked_roles(name)

    def _value_index(self, ptype, field, assertion):
        key = (ptype, field)
        index = self._value_indexes.get(key)
        if index is None or not index.is_current(assertion):
            with self._lock:
                index = self._value_indexes.get(key)
                if index is None or not index.is_current(assertion):
                    index = self._build_value_index(field, assertion)
                    self._value_indexes[key] = index
        return index if index.buckets is not None else None

    @staticmethod
    def _build_value_index(field, assertion):
        policy = assertion.policy
        version = assertion.policy_version
        length = len(policy)
        size = len(assertion.tokens)
        buckets = {}
        try:
            for i, rule in enumerate(policy):
                if len(rule) != size:
                    buckets = None
                    break
                value = rule[field]
                bucket = buckets.get(value)
                if bucket is None:
                    buckets[value] = [i]
                else:
                    bucket.append(i)
        except TypeError:
            buckets = None
        return _ValueIndex(assertion, policy, version, length, buckets)

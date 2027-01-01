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

import ipaddress
import re
from functools import lru_cache
from datetime import datetime

KEY_MATCH2_PATTERN = re.compile(r"(.*?):[^\/]+(.*?)")
KEY_MATCH3_PATTERN = re.compile(r"(.*?){[^\/]+?}(.*?)")
KEY_MATCH4_PATTERN = re.compile(r"{([^/]+)}")
KEY_MATCH5_PATTERN = re.compile(r"{[^/]+}")


WILDCARD_PATTERN = re.compile(r"\.\*|\[\^\\?/\]\+|\.|[^\\^$.|?*+()\[\]{}]")


def _token_group_name(i):
    return "casbinToken" + str(i)


def _token_group(i, expr):
    """returns the named capture group that stands in for the i-th pattern variable,
    so that its value is found by name even when the pattern has capture groups of its own."""
    return "(?P<" + _token_group_name(i) + ">" + expr + ")"


def _replace_tokens(pattern, key2, expr):
    """replaces every match of pattern in key2 with a numbered token group around expr."""
    count = [0]

    def repl(matchobj):
        group = _token_group(count[0], expr)
        count[0] += 1
        return matchobj.group(1) + group + matchobj.group(2)

    return pattern.sub(repl, key2)


def _any_char(c):
    return c != "\n"


def _segment_char(c):
    return c != "/"


@lru_cache(maxsize=1024)
def _parse_wildcards(pattern):
    """splits a path pattern made of literals, ".", "[^/]+" and two or more ".*" into (char test, repeatable) steps,
    returns None for any other pattern."""
    if pattern.count(".*") < 2:
        return None

    steps = []
    pos = 0
    while pos < len(pattern):
        m = WILDCARD_PATTERN.match(pattern, pos)
        if not m:
            return None
        token = m.group()
        if token == ".*":
            steps.append((_any_char, True))
        elif token == ".":
            steps.append((_any_char, False))
        elif len(token) > 1:
            steps.append((_segment_char, False))
            steps.append((_segment_char, True))
        else:
            steps.append((token.__eq__, False))
        pos = m.end()
    return tuple(steps)


def _path_match(key1, pattern):
    """determines whether the whole key1 matches the path pattern. A pattern with several ".*" is matched in
    O(len(key1) * len(pattern)), because re.match() backtracks polynomially on it."""
    steps = _parse_wildcards(pattern)
    if steps is None:
        return regex_match(key1, "^" + pattern + "$")

    end = len(steps)

    def add(states, i):
        states.add(i)
        while i < end and steps[i][1]:
            i += 1
            states.add(i)

    states = set()
    add(states, 0)
    for c in key1:
        next_states = set()
        for i in states:
            if i < end and steps[i][0](c):
                add(next_states, i if steps[i][1] else i + 1)
        if not next_states:
            return False
        states = next_states
    return end in states


def key_match(key1, key2):
    """determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *.
    For example, "/foo/bar" matches "/foo/*"
    """

    i = key2.find("*")
    if i == -1:
        return key1 == key2

    if len(key1) > i:
        return key1[:i] == key2[:i]
    return key1 == key2[:i]


def key_match_func(*args):
    """The wrapper for key_match."""
    name1 = args[0]
    name2 = args[1]

    return key_match(name1, name2)


def key_get(key1, key2):
    """
    key_get returns the matched part
    For example, "/foo/bar/foo" matches "/foo/*"
    "bar/foo" will been returned
    """
    i = key2.find("*")
    if i == -1:
        return ""

    if len(key1) > i:
        if key1[:i] == key2[:i]:
            return key1[i:]
    return ""


def key_match2(key1, key2):
    """determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *.
    For example, "/foo/bar" matches "/foo/*", "/resource1" matches "/:resource"
    """

    key2 = key2.replace("/*", "/.*")
    key2 = KEY_MATCH2_PATTERN.sub(r"\g<1>[^\/]+\g<2>", key2, 0)

    if key2 == "*":
        key2 = "(.*)"

    return _path_match(key1, key2)


def key_match2_func(*args):
    name1 = args[0]
    name2 = args[1]

    return key_match2(name1, name2)


def key_get2(key1, key2, path_var):
    """
    key_get2 returns value matched pattern
    For example, "/resource1" matches "/:resource"
    if the pathVar == "resource", then "resource1" will be returned
    """
    key2 = key2.replace("/*", "/.*")

    keys = re.findall(":[^/]+", key2)
    key2 = _replace_tokens(KEY_MATCH2_PATTERN, key2, "[^/]+")

    if key2 == "*":
        key2 = "(.*)"

    key2 = "^" + key2 + "$"
    values = re.match(key2, key1)
    if values is None:
        return ""
    for i, key in enumerate(keys):
        if path_var == key[1:]:
            return values.group(_token_group_name(i))
    return ""


def key_match3(key1, key2):
    """determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *.
    For example, "/foo/bar" matches "/foo/*", "/resource1" matches "/{resource}"
    """

    if key2 == "*":
        return True

    key2 = key2.replace("/*", "/.*")
    key2 = KEY_MATCH3_PATTERN.sub(r"\g<1>[^\/]+\g<2>", key2, 0)

    return _path_match(key1, key2)


def key_match3_func(*args):
    name1 = args[0]
    name2 = args[1]

    return key_match3(name1, name2)


def key_get3(key1, key2, path_var):
    """
    key_get3 returns value matched pattern
    For example, "project/proj_project1_admin/" matches "project/proj_{project}_admin/"
    if the pathVar == "project", then "project1" will be returned
    """
    key2 = key2.replace("/*", "/.*")

    keys = re.findall(r"{[^/]+?}", key2)
    key2 = _replace_tokens(KEY_MATCH3_PATTERN, key2, "[^/]+?")

    if key2 == "*":
        key2 = "(.*)"

    key2 = "^" + key2 + "$"
    values = re.match(key2, key1)
    if values is None:
        return ""
    for i, key in enumerate(keys):
        if path_var == key[1 : len(key) - 1]:
            return values.group(_token_group_name(i))
    return ""


def key_match4(key1: str, key2: str) -> bool:
    """
    key_match4 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *.
    Besides what key_match3 does, key_match4 can also match repeated patterns:
    "/parent/123/child/123" matches "/parent/{id}/child/{id}"
    "/parent/123/child/456" does not match "/parent/{id}/child/{id}"
    But key_match3 will match both.
    """
    if key2 == "*":
        return True

    key2 = key2.replace("/*", "/.*")

    tokens: [str] = []

    def repl(matchobj):
        group = _token_group(len(tokens), "[^/]+")
        tokens.append(matchobj.group(1))
        return group

    key2 = KEY_MATCH4_PATTERN.sub(repl, key2)

    regexp = re.compile("^" + key2 + "$")
    matches = regexp.match(key1)

    if matches is None:
        return False

    tokens_matches = dict()

    for i in range(len(tokens)):
        token, match = tokens[i], matches.group(_token_group_name(i))

        if token not in tokens_matches.keys():
            tokens_matches[token] = match
        else:
            if tokens_matches[token] != match:
                return False
    return True


def key_match4_func(*args) -> bool:
    """
    key_match4_func is the wrapper for key_match4.
    """
    name1 = args[0]
    name2 = args[1]

    return key_match4(name1, name2)


def key_match5(key1: str, key2: str) -> bool:
    """
    key_match5 determines whether key1 matches the pattern of key2 (similar to RESTful path), key2 can contain a *
    For example,
    - "/foo/bar?status=1&type=2" matches "/foo/bar"
    - "/parent/child1" and "/parent/child1" matches "/parent/*"
    - "/parent/child1?status=1" matches "/parent/*"
    """
    if key2 == "*":
        return True

    i = key1.find("?")
    if i != -1:
        key1 = key1[:i]

    key2 = key2.replace("/*", "/.*")

    key2 = KEY_MATCH5_PATTERN.sub(r"[^/]+", key2, 0)

    return _path_match(key1, key2)


def key_match5_func(*args) -> bool:
    name1 = args[0]
    name2 = args[1]

    return key_match5(name1, name2)


def regex_match(key1, key2):
    """determines whether key1 matches the pattern of key2 in regular expression."""

    res = re.search(key2, key1)
    if res:
        return True
    else:
        return False


def regex_match_func(*args):
    """the wrapper for RegexMatch."""

    name1 = args[0]
    name2 = args[1]

    return regex_match(name1, name2)


def range_match(pattern, pattern_index, test):
    """check the if char `test` in string is match with the scope of [...] in pattern"""

    pattern_len = len(pattern)
    if pattern_index == pattern_len:
        return -1
    negate = pattern[pattern_index] == "!" or pattern[pattern_index] == "^"
    if negate:
        pattern_index += 1
    ok = 0
    while True:
        if pattern_index == pattern_len:
            break
        c = pattern[pattern_index]
        pattern_index += 1
        if c == "]":
            break
        if c == "\\":
            if pattern_index == pattern_len:
                return -1
            c = pattern[pattern_index]
            pattern_index += 1
        if (
            pattern_index != pattern_len
            and pattern[pattern_index] == "-"
            and pattern_index + 1 != pattern_len
            and pattern[pattern_index + 1] != "]"
        ):
            c2 = pattern[pattern_index + 1]
            pattern_index += 2
            if c2 == "\\":
                if pattern_index == pattern_len:
                    return -1
                c2 = pattern[pattern_index]
                pattern_index += 1
            if c <= test <= c2:
                ok = 1
        elif c == test:
            ok = 1

    if ok == negate:
        return -1
    else:
        return pattern_index


_MAX_RUNE = 0x10FFFF


def _bad_glob_pattern():
    return ValueError("syntax error in pattern")


def _index_unescaped_byte(s, c):
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 1
        elif s[i] == c:
            return i
        i += 1
    return -1


def _index_matched_closing_alt(s):
    alts = 1
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 1
        elif s[i] == "{":
            alts += 1
        elif s[i] == "}":
            alts -= 1
            if alts == 0:
                return i
        i += 1
    return -1


def _index_next_alt(s):
    alts = 1
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 1
        elif s[i] == "{":
            alts += 1
        elif s[i] == "}":
            alts -= 1
        elif s[i] == "," and alts == 1:
            return i
        i += 1
    return -1


def _validate_glob_pattern(s):
    alt_depth = 0
    length = len(s)
    i = 0
    while i < length:
        c = s[i]
        if c == "\\":
            i += 1
            if i >= length:
                return False
        elif c == "[":
            i += 1
            if i >= length:
                return False
            if s[i] in "^!":
                i += 1
            if i >= length or s[i] == "]":
                return False
            while i < length:
                if s[i] == "\\":
                    i += 1
                elif s[i] == "]":
                    break
                i += 1
            else:
                return False
        elif c == "{":
            alt_depth += 1
        elif c == "}":
            if alt_depth == 0:
                return False
            alt_depth -= 1
        i += 1
    return alt_depth == 0


def _is_zero_length_glob(pattern):
    if pattern in ("", "*", "**", "/**", "**/", "/**/"):
        return True

    if pattern[0] == "{":
        closing = _index_matched_closing_alt(pattern[1:])
        if closing == -1:
            raise _bad_glob_pattern()
        closing += 1

        pattern_index = 1
        while True:
            comma = _index_next_alt(pattern[pattern_index:closing])
            if comma == -1:
                break
            comma += pattern_index
            if _is_zero_length_glob(pattern[pattern_index:comma] + pattern[closing + 1 :]):
                return True
            pattern_index = comma + 1
        return _is_zero_length_glob(pattern[pattern_index:closing] + pattern[closing + 1 :])

    if not _validate_glob_pattern(pattern):
        raise _bad_glob_pattern()
    return False


def _glob_match(pattern, name, ds_pattern_bt, ds_name_bt, star_pattern_bt, star_name_bt, pattern_index, name_index):
    """a port of Match() in github.com/bmatcuk/doublestar/v4, which Go Casbin uses for globMatch."""

    pattern_len = len(pattern)
    name_len = len(name)
    start_of_segment = True
    while name_index < name_len:
        if pattern_index < pattern_len:
            c = pattern[pattern_index]
            if c == "*":
                pattern_index += 1
                if pattern_index < pattern_len and pattern[pattern_index] == "*":
                    # "**" only spans directories as a whole segment, otherwise it acts like "*"
                    pattern_index += 1
                    if start_of_segment:
                        if pattern_index >= pattern_len:
                            return True
                        if pattern[pattern_index] == "/":
                            pattern_index += 1
                            ds_pattern_bt = pattern_index
                            ds_name_bt = name_index
                            star_pattern_bt = -1
                            star_name_bt = -1
                            continue
                start_of_segment = False
                star_pattern_bt = pattern_index
                star_name_bt = name_index
                continue

            elif c == "?":
                start_of_segment = False
                if name[name_index] != "/":
                    pattern_index += 1
                    name_index += 1
                    continue

            elif c == "[":
                start_of_segment = False
                pattern_index += 1
                if pattern_index >= pattern_len:
                    raise _bad_glob_pattern()
                name_rune = ord(name[name_index])

                matched = False
                negate = pattern[pattern_index] in "!^"
                if negate:
                    pattern_index += 1
                if pattern_index >= pattern_len or pattern[pattern_index] == "]":
                    raise _bad_glob_pattern()

                last = _MAX_RUNE
                while pattern_index < pattern_len and pattern[pattern_index] != "]":
                    pattern_rune = ord(pattern[pattern_index])
                    pattern_index += 1

                    if (
                        last < _MAX_RUNE
                        and pattern_rune == ord("-")
                        and pattern_index < pattern_len
                        and pattern[pattern_index] != "]"
                    ):
                        if pattern[pattern_index] == "\\":
                            pattern_index += 1
                        if pattern_index < pattern_len:
                            pattern_rune = ord(pattern[pattern_index])
                            pattern_index += 1
                        else:
                            pattern_rune = 0xFFFD
                        if last <= name_rune <= pattern_rune:
                            matched = True
                            break
                        last = _MAX_RUNE
                        continue

                    if pattern_rune == ord("\\"):
                        if pattern_index < pattern_len:
                            pattern_rune = ord(pattern[pattern_index])
                            pattern_index += 1
                        else:
                            pattern_rune = 0xFFFD

                    if pattern_rune == name_rune:
                        matched = True
                        break
                    last = pattern_rune

                if matched == negate:
                    if pattern_index >= pattern_len:
                        raise _bad_glob_pattern()
                else:
                    closing = _index_unescaped_byte(pattern[pattern_index:], "]")
                    if closing == -1:
                        raise _bad_glob_pattern()
                    pattern_index += closing + 1
                    name_index += 1
                    continue

            elif c == "{":
                before = pattern_index
                pattern_index += 1
                closing = _index_matched_closing_alt(pattern[pattern_index:])
                if closing == -1:
                    raise _bad_glob_pattern()
                closing += pattern_index

                while True:
                    comma = _index_next_alt(pattern[pattern_index:closing])
                    if comma == -1:
                        break
                    comma += pattern_index
                    if _glob_match(
                        pattern[:before] + pattern[pattern_index:comma] + pattern[closing + 1 :],
                        name,
                        ds_pattern_bt,
                        ds_name_bt,
                        star_pattern_bt,
                        star_name_bt,
                        before,
                        name_index,
                    ):
                        return True
                    pattern_index = comma + 1
                return _glob_match(
                    pattern[:before] + pattern[pattern_index:closing] + pattern[closing + 1 :],
                    name,
                    ds_pattern_bt,
                    ds_name_bt,
                    star_pattern_bt,
                    star_name_bt,
                    before,
                    name_index,
                )

            else:
                if c == "\\":
                    pattern_index += 1
                    if pattern_index >= pattern_len:
                        raise _bad_glob_pattern()
                pattern_char = pattern[pattern_index]
                if pattern_char == name[name_index]:
                    pattern_index += 1
                    name_index += 1
                    start_of_segment = pattern_char == "/"
                    continue
                if pattern_index > 0 and pattern[pattern_index - 1] == "\\":
                    pattern_index -= 1

        if star_pattern_bt >= 0 and name[star_name_bt] != "/":
            star_name_bt += 1
            pattern_index = star_pattern_bt
            name_index = star_name_bt
            start_of_segment = False
            continue

        if ds_pattern_bt >= 0:
            name_index = ds_name_bt
            separator_found = False
            while name_index < name_len:
                name_index += 1
                if name[name_index - 1] == "/":
                    ds_name_bt = name_index
                    pattern_index = ds_pattern_bt
                    start_of_segment = True
                    separator_found = True
                    break
            if separator_found:
                continue

        if pattern_index < pattern_len and not _validate_glob_pattern(pattern[pattern_index:]):
            raise _bad_glob_pattern()
        return False

    return _is_zero_length_glob(pattern[pattern_index:])


def glob_match(string, pattern):
    """determines whether string matches the pattern in glob expression.
    "**" matches zero or more directories, "{a,b}" matches either alternative,
    and a trailing slash is significant, the same as Go Casbin."""

    return _glob_match(pattern, string, -1, -1, -1, -1, 0, 0)


def glob_match_func(*args):
    """the wrapper for globMatch."""

    string = args[0]
    pattern = args[1]

    return glob_match(string, pattern)


def ip_match(ip1, ip2):
    """IPMatch determines whether IP address ip1 matches the pattern of IP address ip2, ip2 can be an IP address or a CIDR pattern.
    For example, "192.168.2.123" matches "192.168.2.0/24"
    """
    ip1 = ipaddress.ip_address(ip1)
    try:
        network = ipaddress.ip_network(ip2, strict=False)
        return ip1 in network
    except ValueError:
        return ip1 == ip2


def ip_match_func(*args):
    """the wrapper for IPMatch."""

    ip1 = args[0]
    ip2 = args[1]

    return ip_match(ip1, ip2)


def generate_g_function(rm):
    """the factory method of the g(_, _) function."""

    def f(*args):
        name1 = args[0]
        name2 = args[1]

        if not rm:
            return name1 == name2
        elif 2 == len(args):
            return rm.has_link(name1, name2)
        else:
            domain = str(args[2])
            return rm.has_link(name1, name2, domain)

    return f


def generate_conditional_g_function(crm):
    """the factory method of the g(_, _[, _]) function with conditions."""

    def conditional_g_function(*args):
        name1, name2 = args[0], args[1]

        if crm is None:
            has_link = name1 == name2
        elif len(args) == 2:
            has_link = crm.has_link(name1, name2)
        else:
            domain = str(args[2])
            has_link = crm.has_link(name1, name2, domain)

        return has_link

    return conditional_g_function


def time_match_func(*args):
    """the wrapper for TimeMatch."""
    if len(args) != 2:
        raise RuntimeError("time_match requires 2 arguments")

    start_time, end_time = args[0], args[1]

    try:
        now = datetime.now()
        if start_time != "_":
            start = datetime.strptime(start_time, "%Y-%m-%d %H:%M:%S")
            if not now > start:
                return False

        if end_time != "_":
            end = datetime.strptime(end_time, "%Y-%m-%d %H:%M:%S")
            if not now < end:
                return False

        return True
    except Exception as e:
        raise RuntimeError(e)

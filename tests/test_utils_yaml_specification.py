# Copyright 2026 Daniel Fett

# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at

#     http://www.apache.org/licenses/LICENSE-2.0

# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import pytest
import io

from sd_jwt import __version__
from sd_jwt.utils.yaml_specification import _yaml_load_specification
from sd_jwt.common import SDObj

YAML_TESTCASES = [
    """
user_claims:
  is_over:
    !sd "13": True
    !sd "18": False
    !sd "21": False
""",
"""
yaml_parsing: |
    Multiline text
    is also supported
"""
]

YAML_TESTCASES_EXPECTED = [
    {
        "user_claims": {
            "is_over": {
                SDObj("13"): True,
                SDObj("18"): False,
                SDObj("21"): False,
            }
        }
    },
    {
        "yaml_parsing": "Multiline text\nis also supported\n"
    }
]


@pytest.mark.parametrize(
    "yaml_testcase,expected", zip(YAML_TESTCASES, YAML_TESTCASES_EXPECTED)
)
def test_parsing_yaml(yaml_testcase, expected):
    # load_yaml_specification expects a file-like object, so we wrap the string in an io.StringIO

    yaml_testcase = io.StringIO(yaml_testcase)
    result = _yaml_load_specification(yaml_testcase)
    assert result == expected

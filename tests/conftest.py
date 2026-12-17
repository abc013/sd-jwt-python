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

from pathlib import Path
import pytest

from sd_jwt.utils.yaml_specification import load_yaml_specification
from sd_jwt.utils.demo_utils import load_yaml_settings

tc_basedir = Path(__file__).parent / "testcases"

def pytest_generate_tests(metafunc):
    # load all test cases from the subdirectory "testcases" below the current file's directory
    # and generate a test case for each one
    if "testcase" in metafunc.fixturenames:
        testcases = list(tc_basedir.glob("*/specification.yml"))
        metafunc.parametrize(
            "testcase", [load_yaml_specification(t) for t in testcases], ids=[t.parent.name for t in testcases]
        )

@pytest.fixture
def settings():
    settings_file = tc_basedir / "settings.yml"
    return load_yaml_settings(settings_file)

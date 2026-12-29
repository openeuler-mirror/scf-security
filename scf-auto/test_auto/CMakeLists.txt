# Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.
# Secure Communication Framework is licensed under Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan
# PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#          http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
# KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
# NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
# See the Mulan PSL v2 for more details.

file(GLOB_RECURSE TEST_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/test_cpp/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/test_utils/*.cpp"
)

add_executable(scf_automation_tests ${TEST_SOURCES})

target_include_directories(scf_automation_tests PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/test_include"
    "${SCF_INCLUDE_DIR}"
)

target_compile_definitions(scf_automation_tests PRIVATE
    SCF_AUTO_WORK_DIR="${CMAKE_CURRENT_BINARY_DIR}"
)

target_link_libraries(scf_automation_tests PRIVATE
    GTest::gtest
    "${SCF_LIBRARY}"
    "${BOUNDSCHECK_LIBRARY}"
)

set_target_properties(scf_automation_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

include(GoogleTest)
gtest_discover_tests(scf_automation_tests DISCOVERY_MODE PRE_TEST)

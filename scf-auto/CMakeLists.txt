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

cmake_minimum_required(VERSION 3.20)

project(scf_security_automation LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(SCF_GTEST_SOURCE_DIR "" CACHE PATH
    "Optional GoogleTest source directory for offline framework development")

find_path(SCF_INCLUDE_DIR NAMES scf.h)
if(NOT SCF_INCLUDE_DIR)
    message(FATAL_ERROR "scf.h was not found; install the scf-security development RPM")
endif()

find_library(SCF_LIBRARY NAMES scf)
if(NOT SCF_LIBRARY)
    message(FATAL_ERROR "libscf.so was not found; install the scf-security RPM")
endif()

find_library(BOUNDSCHECK_LIBRARY NAMES boundscheck)
if(NOT BOUNDSCHECK_LIBRARY)
    message(FATAL_ERROR "libboundscheck.so was not found; install the libboundscheck development RPM")
endif()

if(SCF_GTEST_SOURCE_DIR)
    add_subdirectory("${SCF_GTEST_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/_deps/googletest" EXCLUDE_FROM_ALL)
else()
    find_package(GTest REQUIRED)
endif()

include(CTest)
enable_testing()

add_subdirectory(test_auto)

#!/usr/bin/env bash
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

set -euo pipefail

repo_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
build_dir=${SCF_AUTOMATION_BUILD_DIR:-${repo_dir}/build}

cmake_args=(
    -S "${repo_dir}"
    -B "${build_dir}"
    -DCMAKE_BUILD_TYPE=Release
)

if [[ -n ${SCF_GTEST_SOURCE_DIR:-} ]]; then
    cmake_args+=("-DSCF_GTEST_SOURCE_DIR=${SCF_GTEST_SOURCE_DIR}")
fi
if [[ -n ${SCF_INCLUDE_DIR:-} ]]; then
    cmake_args+=("-DSCF_INCLUDE_DIR=${SCF_INCLUDE_DIR}")
fi
if [[ -n ${SCF_LIBRARY:-} ]]; then
    cmake_args+=("-DSCF_LIBRARY=${SCF_LIBRARY}")
fi

cmake "${cmake_args[@]}"
cmake --build "${build_dir}" --parallel

# 全量执行用例，不做过滤。RBAC 用例依赖 openssl 命令行动态签发证书，
# 预置证书从 test_auto 源码目录读取，生成的临时证书写入构建目录。
"${build_dir}/bin/scf_automation_tests" "$@"

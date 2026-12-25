/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2025. All rights reserved.
 * Secure Communication Framework is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan
 * PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY
 * KIND, EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO
 * NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

#include <gtest/gtest.h>
#include <scf.h>
#include <scf_errno.h>

#include "test_log.h"

namespace test {

TEST(ScfApiSmoke, ExternalLogCallbackReceivesLogs)
{
    char libPath[] = "/usr/lib64";
    ASSERT_EQ(scf::SCF_Init(SCF_INIT_FLAG_OPENSSL, libPath), SCF_SUCCESS);
    fw::ResetLog();
    scf::SetExternalLogFunction(fw::TestLogCallback);

    /* SCF_FreeBuffer 的返回值为 void，这里验证空指针入参不会崩溃，且错误信息通过外部日志回调上报 */
    char *buffer = nullptr;
    size_t bufferLen = 0;
    scf::SCF_FreeBuffer(&buffer, bufferLen);

    EXPECT_EQ(fw::GetLogLevel(), scf::LOG_LEVEL_ERROR);
    EXPECT_NE(fw::GetLogMessage().find("buffer is nullptr"), std::string::npos);
    scf::SetExternalLogFunction(nullptr);
    scf::SCF_DeInit();
}

} // namespace test

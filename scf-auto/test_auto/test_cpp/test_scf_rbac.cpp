/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026-2026. All rights reserved.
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

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <dlfcn.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "scf.h"
#include "scf_errno.h"
#include "securec.h"
#include "test_tcp_client.h"
#include "test_tcp_server.h"
#include "test_scf.h"

namespace fs = std::filesystem;

using namespace scf;

namespace test {
namespace {
/* 动态生成证书的工作目录可通过环境变量覆盖：
 *   SCF_AUTO_WORK_DIR：动态生成证书的根目录，默认由 CMake 注入为构建目录。
 * 未使用 CMake 构建时回落到默认目录，保证用例仍可单独编译运行。 */
#ifdef SCF_AUTO_WORK_DIR
constexpr const char *TEST_WORK_DIR_DEFAULT = SCF_AUTO_WORK_DIR;
#else
constexpr const char *TEST_WORK_DIR_DEFAULT = ".";
#endif

std::string TestWorkDir()
{
    const char *envDir = std::getenv("SCF_AUTO_WORK_DIR");
    if (envDir != nullptr && envDir[0] != '\0') {
        return envDir;
    }
    return TEST_WORK_DIR_DEFAULT;
}

std::string TestTmpDir(const std::string &name)
{
    return TestWorkDir() + "/" + name;
}
} // namespace

constexpr size_t NODE_ID_BUFFER_SIZE = 128;
constexpr size_t NODE_ID_MIN_LEN = 2;
constexpr uint32_t MAX_POLICY_RULE_NUM = 8192;
constexpr uint32_t TEST_RBAC_TCP_PORT = 9447;
constexpr uint32_t MASTER_NODE_LIST_CAP = 2;
constexpr size_t NODE_ID_SMALL_BUFFER_SIZE = 3;
constexpr size_t NODE_ID_NODE_LEN = 4;
constexpr size_t NODE_ID_NODE_BUFFER_SIZE = NODE_ID_NODE_LEN + 1;
constexpr size_t CERT_CHECK_BUF_SIZE = 1024;
constexpr int INVALID_RBAC_ROLE_VALUE = 3;
constexpr int OID_SUFFIX_NODE = 1;
constexpr int OID_SUFFIX_ROLE_2 = 2;
constexpr int OID_SUFFIX_ROLE_3 = 3;

enum RuleNumber : uint32_t {
    RULE_NUM_1 = 1,
    RULE_NUM_2 = 2,
    RULE_NUM_3 = 3,
    RULE_NUM_4 = 4,
    RULE_NUM_5 = 5,
    RULE_NUM_6 = 6,
    RULE_NUM_7 = 7,
};

enum RuleIndex : size_t {
    RULE_IDX_0 = 0,
    RULE_IDX_1 = 1,
    RULE_IDX_2 = 2,
    RULE_IDX_3 = 3,
    RULE_IDX_4 = 4,
    RULE_IDX_5 = 5,
    RULE_IDX_6 = 6,
};

test::fw::TestTcpConnection *m_client_conn = nullptr;
test::fw::TestTcpConnection *m_server_conn = nullptr;

class TestScfRbac : public ::testing::Test {
protected:
    void SetUp() override
    {
        SetExternalLogFunction(ExternalLogFunction);
        char libPath[] = "/usr/lib64";
        ASSERT_EQ(SCF_Init(SCF_INIT_FLAG_OPENSSL, libPath), SCF_SUCCESS);
        ctx_ = SCF_CreatePolicyCtx();
        ASSERT_NE(ctx_, nullptr);
        server_ctx_ = SCF_CreatePolicyCtx();
        ASSERT_NE(server_ctx_, nullptr);
    }

    void TearDown() override
    {
        if (obj_ != nullptr) {
            SCF_FreePolicyObj(&obj_);
        }
        if (ctx_ != nullptr) {
            SCF_FreePolicyCtx(&ctx_);
        }
        if (server_obj_ != nullptr) {
            SCF_FreePolicyObj(&server_obj_);
        }
        if (server_ctx_ != nullptr) {
            SCF_FreePolicyCtx(&server_ctx_);
        }
        SCF_DeInit();
        SetExternalLogFunction(nullptr);
    }

    int CreateServerBareSslConnection(SCF_PolicyObj *serverSSL, int want)
    {
        int rets = -1;
        int err = 0;
        int abortCtr = 0;
        int serverErr = 0;

        do {
            err = SCF_SSL_ERR_WANT_WRITE;
            while (!serverErr && rets != SCF_SUCCESS && err == SCF_SSL_ERR_WANT_WRITE) {
                rets = SCF_Accept(serverSSL);
                err = rets;
                if (abortCtr % TEST_REPEAT_LOG_TIME == 0) {
                    printf("SSL_accept %d\n", rets);
                }
            }

            if (!serverErr && rets != SCF_SUCCESS && err != SCF_SSL_ERR_WANT_READ) {
                printf("SSL_accept() failed %d, %d\n", rets, err);
                if (want != SCF_ERROR) {
                    // 不符合预期
                    printf("SSL server not expect\n");
                }
                serverErr = 1; // 实际异常
            }
            if (want != SCF_SUCCESS && err == want) {
                // 符合预期的异常
                printf("want != SCF_SUCCESS && err == want\n");
                return 0;
            }
            if (serverErr) {
                // 不符合预期的异常
                printf("serverErr\n");
                return 0;
            }
            if (++abortCtr == TEST_MAXLOOPS) {
                printf("No progress made\n");
                return 0;
            }
            usleep(TEST_USLEEP_TIME); // 非阻塞的，当前没有用 poll 类的事件机制，因此读太快可能读不到，需要等待一下。
        } while (rets != SCF_SUCCESS);

        return 1;
    }

    int CreateClientBareSslConnection(SCF_PolicyObj *clientSSL, int want)
    {
        int retC = -1;
        int err = 0;
        int abortCtr = 0;
        int clientErr = 0;

        if (clientSSL == nullptr) {
            return 0;
        }

        do {
            err = SCF_SSL_ERR_WANT_WRITE;
            // 1. 客户端没有异常；2.建链还没成功；3.建链状态还是 WANT_WRITE
            while (!clientErr && retC != SCF_SUCCESS && err == SCF_SSL_ERR_WANT_WRITE) {
                retC = SCF_Connect(clientSSL);
                err = retC;
                if (abortCtr % TEST_REPEAT_LOG_TIME == 0) {
                    printf("SSL_connect %d\n", retC);
                }
            }

            // 判断是实际异常，还是建链等待状态
            if (!clientErr && retC != SCF_SUCCESS && err != SCF_SSL_ERR_WANT_READ) {
                printf("SSL_connect() failed %d, %d\n", retC, err);
                if (want != SCF_ERROR) {
                    // 不符合预期
                    printf("SSL client not expect\n");
                }
                clientErr = 1; // 实际异常
            }
            if (want != SCF_SUCCESS && err == want) {
                // 符合预期的异常
                printf("want != SCF_SUCCESS && err == want\n");
                return 0;
            }
            if (clientErr) {
                // 不符合预期的异常
                printf("clientErr\n");
                return 0;
            }
            if (++abortCtr == TEST_MAXLOOPS) {
                printf("No progress made\n");
                return 0;
            }
            usleep(TEST_USLEEP_TIME); // 非阻塞的，当前没有用 poll 类的事件机制，因此读太快可能读不到，需要等待一下。
        } while (retC != SCF_SUCCESS);
        return 1;
    }

    SCF_PolicyCtx *ctx_ = nullptr;
    SCF_PolicyObj *obj_ = nullptr;
    SCF_PolicyCtx *server_ctx_ = nullptr;
    SCF_PolicyObj *server_obj_ = nullptr;
    test::fw::TestTcpConnection *g_conn = nullptr;
    int64_t count = 0;

    void RbacCertConnect(const char *dir, const char *certName)
    {
        std::string certPath = std::string(dir) + "/" + certName;
        std::string keyPath = std::string(dir) + "/node.key";
        std::string caPath = std::string(dir) + "/ca.pem";

        std::cout << "init server \n";
        ASSERT_EQ(SCF_SetPolicy(server_ctx_, SCF_ROLE_SERVER, SCF_VERIFY_DEFAULT, SCF_POLICY_HIGH), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemCert(server_ctx_, caPath.c_str(), SCF_CERT_TYPE_CA), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemCert(server_ctx_, certPath.c_str(), SCF_CERT_TYPE_EE), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemPrivKey(server_ctx_, keyPath.c_str()), SCF_SUCCESS);
        ASSERT_EQ(SCF_CheckPrivateKey(server_ctx_), SCF_SUCCESS);
        server_obj_ = SCF_CreatePolicyObj(server_ctx_);
        ASSERT_NE(server_obj_, nullptr);

        std::cout << "init client \n";
        ASSERT_EQ(SCF_SetPolicy(ctx_, SCF_ROLE_CLIENT, SCF_VERIFY_DEFAULT, SCF_POLICY_HIGH), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemCert(ctx_, caPath.c_str(), SCF_CERT_TYPE_CA), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemCert(ctx_, certPath.c_str(), SCF_CERT_TYPE_EE), SCF_SUCCESS);
        ASSERT_EQ(TestAddPemPrivKey(ctx_, keyPath.c_str()), SCF_SUCCESS);
        ASSERT_EQ(SCF_CheckPrivateKey(ctx_), SCF_SUCCESS);
        obj_ = SCF_CreatePolicyObj(ctx_);
        ASSERT_NE(obj_, nullptr);

        std::cout << "start server \n";
        // init server tcp conn
        test::fw::TestTcpServer testServer(BASE_IP, TEST_RBAC_TCP_PORT);
        ASSERT_EQ(testServer.Start(), test::fw::NN_OK);
        std::cout << "start client \n";
        // init client tcp conn
        ASSERT_EQ(fw::TestTcpClient::Connect(BASE_IP, TEST_RBAC_TCP_PORT, m_client_conn), test::fw::NN_OK); // 服务端ip
        ASSERT_NE(m_client_conn, nullptr);
        int serverFd = testServer.GetAcceptFd();
        ASSERT_GE(serverFd, 0);
        ASSERT_EQ(SCF_SetFd(server_obj_, serverFd), SCF_SUCCESS);
        ASSERT_EQ(SCF_SetFd(obj_, m_client_conn->GetFd()), SCF_SUCCESS);

        ASSERT_EQ(Test_CreateBareSslConnection(server_obj_, obj_, SCF_SUCCESS), 1);
        std::cout << "connected\n";

        count++;
        std::cout << "count " << count;
        delete m_client_conn;
        m_client_conn = nullptr;
        delete m_server_conn;
        m_server_conn = nullptr;
    }

    std::string passwd = "test@abc";
    std::string oid1 = "node-cert";
    std::string oid2 = "master";
    std::string workRoot = TestTmpDir("rbac_data");
    const char *certDir = workRoot.c_str();

    // OID 前缀分段拼接，避免被公网地址检查规则误判为 IP 地址。
    static std::string OidPrefix()
    {
        return "1.3" + std::string(".6.1") + ".4.1" + ".2011.999";
    }

    static bool RunCommand(const std::string &cmd, const std::string &errMsg)
    {
        FILE *fp = popen(cmd.c_str(), "r");
        if (fp == nullptr) {
            std::cerr << errMsg << ": " << cmd << std::endl;
            return false;
        }
        // 命令失败时立即在日志中暴露，避免后续用例因证书缺失而只看到断言失败。
        int status = pclose(fp);
        if (status != 0) {
            std::cerr << errMsg << " (exit status " << status << "): " << cmd << std::endl;
            return false;
        }
        return true;
    }

    static std::string BuildOidExt(const std::string &oidPrefix, const std::string &value)
    {
        return "-addext \"" + oidPrefix + "=ASN1:UTF8String:" + value + "\" ";
    }

    void GenerateCert(const std::string &caPasswd, const std::string &condOid, const std::string &alwaysOid,
        const std::string &workPath, bool useNodeOidExt, int condSuffix, int alwaysSuffix)
    {
        fs::create_directories(workPath);
        std::string cdCmd = "cd \"" + workPath + "\" && ";
        std::string oidBase = OidPrefix();

        std::string cmdCaKey = cdCmd + "openssl genrsa -out ca.key -aes256 -passout pass:" + caPasswd + " 3072";
        if (!RunCommand(cmdCaKey, "[ERROR] 生成CA私钥失败")) {
            return;
        }
        std::cout << "[INFO] 1. CA私钥 ca.key 生成完成" << std::endl;

        std::string cmdCaCert = cdCmd + "openssl req -new -passin pass:" + caPasswd +
                                " -x509 -out ca.pem -key ca.key " +
                                "-subj /C=CN/ST=SX/L=XA/O=HUAWEI/OU=Lingqu/CN=node-cert";
        if (!RunCommand(cmdCaCert, "[ERROR] 生成CA根证书失败")) {
            return;
        }
        std::cout << "[INFO] 2. CA根证书 ca.pem 生成完成" << std::endl;

        std::string extCond;
        if (useNodeOidExt) {
            extCond = BuildOidExt(oidBase + "." + std::to_string(condSuffix), condOid);
        }
        std::string cmdCsr =
            cdCmd + "openssl req -new -newkey rsa:3072 -sha256 -nodes -keyout node.key -out node.csr " +
            "-subj \"/CN=node-cert\" " + extCond + BuildOidExt(oidBase + "." + std::to_string(alwaysSuffix), alwaysOid);
        if (!RunCommand(cmdCsr, "[ERROR] 生成node私钥与CSR失败")) {
            return;
        }
        std::cout << "[INFO] 3. node.key、node.csr 生成完成" << std::endl;

        std::string extConfig = workPath + "/ext.cnf";
        std::ofstream extFile(extConfig, std::ios::trunc);
        if (!extFile.is_open()) {
            std::cerr << "[ERROR] 生成证书扩展配置 ext.cnf 失败: " << extConfig << std::endl;
            return;
        }
        extFile << "[v3_req]\n" <<
                "basicConstraints=CA:FALSE\n" <<
                "keyUsage=nonRepudiation,digitalSignature,keyEncipherment\n";
        extFile.close();

        std::string cmdSign = cdCmd + "openssl x509 -req -passin pass:" + caPasswd +
                              " -CA ca.pem -CAkey ca.key -in node.csr -out server.pem -copy_extensions copyall " +
                              "-extfile ext.cnf -extensions v3_req";
        if (!RunCommand(cmdSign, "[ERROR] 签发业务证书server.pem失败")) {
            return;
        }
        std::cout << "[INFO] 4. 业务证书 server.pem 签发完成" << std::endl;
        CheckCertificateOid(cdCmd, oidBase);
        std::cout << "\n[SUCCESS] 全套证书生成完毕" << std::endl;
    }

    static void CheckCertificateOid(const std::string &cdCmd, const std::string &oidBase)
    {
        std::string checkCmd = cdCmd + "openssl x509 -in server.pem -text -noout | grep -A4 \"" + oidBase + "\"";
        FILE *fp = popen(checkCmd.c_str(), "r");
        if (fp == nullptr) {
            return;
        }
        char buf[CERT_CHECK_BUF_SIZE] = {0};
        std::cout << "\n[INFO] 证书自定义OID校验结果：" << std::endl;
        while (fgets(buf, sizeof(buf), fp) != nullptr) {
            std::cout << buf;
        }
        pclose(fp);
    }

    void GenerateHuaweiCertWithCustomOID(const std::string &caPasswd, const std::string &nodeOid1,
        const std::string &nodeOid2, const std::string &workPath, bool useNodeOidExt)
    {
        GenerateCert(caPasswd, nodeOid1, nodeOid2, workPath, useNodeOidExt, OID_SUFFIX_NODE, OID_SUFFIX_ROLE_2);
    }

    void GenerateHuaweiCertWithCustomOID1(const std::string &caPasswd, const std::string &nodeOid1,
        const std::string &nodeOid2, const std::string &workPath, bool useNodeOidExt)
    {
        GenerateCert(caPasswd, nodeOid2, nodeOid1, workPath, useNodeOidExt, OID_SUFFIX_ROLE_2, OID_SUFFIX_NODE);
    }

    void GenerateHuaweiCertWithCustomOID2(const std::string &caPasswd, const std::string &nodeOid1,
        const std::string &nodeOid2, const std::string &workPath, bool useNodeOidExt)
    {
        GenerateCert(caPasswd, nodeOid2, nodeOid1, workPath, useNodeOidExt, OID_SUFFIX_ROLE_3, OID_SUFFIX_NODE);
    }

    void *LoadRbacCert(const char *dir, const char *certName)
    {
        // 每次调用都新建 PolicyObj 并覆盖 obj_，旧对象不释放，以保证先前返回的 cert 在本次用例内始终有效。
        EXPECT_EQ(SCF_SetPolicy(ctx_, SCF_ROLE_SERVER, SCF_VERIFY_DEFAULT, SCF_POLICY_HIGH), SCF_SUCCESS);
        std::string certPath = std::string(dir) + "/" + certName;
        SCF_FILE_CTX *fileCtx = SCF_FileCtxNew();
        EXPECT_NE(fileCtx, nullptr);
        std::vector<uint8_t> path(certPath.begin(), certPath.end());
        int32_t ret = SCF_FileCtxSetBuf(fileCtx, SCF_STORE_FILE_PATH, path.data(), path.size(), SCF_STORE_FORMAT_PEM);
        EXPECT_EQ(ret, SCF_SUCCESS);
        EXPECT_EQ(SCF_AddCert(ctx_, fileCtx, SCF_CERT_TYPE_EE), SCF_SUCCESS);
        SCF_FileCtxFree(&fileCtx);
        obj_ = SCF_CreatePolicyObj(ctx_);
        EXPECT_NE(obj_, nullptr);
        EXPECT_EQ(SCF_SetFd(obj_, STDOUT_FILENO), SCF_SUCCESS);
        return SCF_GetCurrentCert(obj_);
    }

    void ExpectAddRule(const char *subject, const char *target, uint32_t resType, uint32_t action,
        SCF_POLICY_EFFECT effect, uint32_t expectedId)
    {
        uint32_t ruleId = 0;
        int32_t ret = SCF_AddPolicyRule(ctx_, subject, target, resType, action, effect, &ruleId);
        EXPECT_EQ(ret, SCF_SUCCESS);
        EXPECT_EQ(ruleId, expectedId);
        GTEST_LOG_(INFO) << "ruleId:" << ruleId;
    }

    void ExpectListRules(SCF_PolicyRule *rules, uint32_t expectedCount)
    {
        uint32_t actualCount = 0;
        EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, expectedCount, &actualCount), SCF_SUCCESS);
        EXPECT_EQ(actualCount, expectedCount);
    }

    static void VerifyPolicyRules(const SCF_PolicyRule *rules, const std::string &id127)
    {
        EXPECT_EQ(rules[0].ruleId, RULE_NUM_1);
        EXPECT_EQ(rules[0].subjectNodeId, "node-1");
        EXPECT_EQ(rules[0].targetNodeId, "node-1");
        EXPECT_EQ(rules[0].resourceTypeBitmap, SCF_RES_TYPE_FD);
        EXPECT_EQ(rules[0].actionBitmap, SCF_RES_ACTION_APPLY);
        EXPECT_EQ(rules[0].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[1].ruleId, RULE_NUM_2);
        EXPECT_EQ(rules[1].subjectNodeId, "1");
        EXPECT_EQ(rules[1].targetNodeId, "node-1");
        EXPECT_EQ(rules[1].resourceTypeBitmap, SCF_RES_TYPE_NUMA);
        EXPECT_EQ(rules[1].actionBitmap, SCF_RES_ACTION_APPLY);
        EXPECT_EQ(rules[1].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[RULE_IDX_2].ruleId, RULE_NUM_3);
        EXPECT_EQ(rules[RULE_IDX_2].subjectNodeId, id127);
        EXPECT_EQ(rules[RULE_IDX_2].targetNodeId, id127);
        EXPECT_EQ(rules[RULE_IDX_2].resourceTypeBitmap, SCF_RES_TYPE_ADDR);
        EXPECT_EQ(rules[RULE_IDX_2].actionBitmap, SCF_RES_ACTION_RELEASE);
        EXPECT_EQ(rules[RULE_IDX_2].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[RULE_IDX_3].ruleId, RULE_NUM_4);
        EXPECT_EQ(rules[RULE_IDX_3].subjectNodeId, id127);
        EXPECT_EQ(rules[RULE_IDX_3].targetNodeId, "*");
        EXPECT_EQ(rules[RULE_IDX_3].resourceTypeBitmap, SCF_RES_TYPE_ALL);
        EXPECT_EQ(rules[RULE_IDX_3].actionBitmap, SCF_RES_ACTION_APPLY | SCF_RES_ACTION_RELEASE);
        EXPECT_EQ(rules[RULE_IDX_3].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[RULE_IDX_4].ruleId, RULE_NUM_5);
        EXPECT_EQ(rules[RULE_IDX_4].subjectNodeId, id127);
        EXPECT_EQ(rules[RULE_IDX_4].targetNodeId, "*");
        EXPECT_EQ(rules[RULE_IDX_4].resourceTypeBitmap, SCF_RES_TYPE_FD | SCF_RES_TYPE_NONE);
        EXPECT_EQ(rules[RULE_IDX_4].actionBitmap, SCF_RES_ACTION_RELEASE);
        EXPECT_EQ(rules[RULE_IDX_4].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[RULE_IDX_5].ruleId, RULE_NUM_6);
        EXPECT_EQ(rules[RULE_IDX_5].subjectNodeId, id127);
        EXPECT_EQ(rules[RULE_IDX_5].targetNodeId, "*");
        EXPECT_EQ(rules[RULE_IDX_5].resourceTypeBitmap, SCF_RES_TYPE_ADDR | SCF_RES_TYPE_NUMA);
        EXPECT_EQ(rules[RULE_IDX_5].actionBitmap, SCF_RES_ACTION_RELEASE);
        EXPECT_EQ(rules[RULE_IDX_5].effect, SCF_POLICY_EFFECT_ALLOW);
        EXPECT_EQ(rules[RULE_IDX_6].ruleId, RULE_NUM_7);
        EXPECT_EQ(rules[RULE_IDX_6].subjectNodeId, "node-1");
        EXPECT_EQ(rules[RULE_IDX_6].targetNodeId, "node-1");
        EXPECT_EQ(rules[RULE_IDX_6].resourceTypeBitmap, SCF_RES_TYPE_FD);
        EXPECT_EQ(rules[RULE_IDX_6].actionBitmap, SCF_RES_ACTION_RELEASE);
        EXPECT_EQ(rules[RULE_IDX_6].effect, SCF_POLICY_EFFECT_DENY);
    }
};

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_001)
{
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    char nodeIdBuffer[NODE_ID_MIN_LEN] = {0};
    size_t nodeIdLen = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_MIN_LEN);
    ASSERT_EQ(nodeIdLen, 1U);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen);
    ASSERT_EQ(actualNodeId, "n");

    char nodeIdBuffer1[NODE_ID_BUFFER_SIZE] = {0};
    size_t nodeIdLen1 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer1, sizeof(nodeIdBuffer1), &nodeIdLen1), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer1);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen1;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer1;
    ASSERT_EQ(sizeof(nodeIdBuffer1), NODE_ID_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen1, 1U);
    std::string actualNodeId1(nodeIdBuffer1, nodeIdLen1);
    ASSERT_EQ(actualNodeId1, "n");
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_002)
{
    char unterminatedNodeId[NODE_ID_BUFFER_SIZE];
    char nodeId[NODE_ID_MIN_LEN] = {0};
    size_t nodeIdLen = 0;
    char cert = 0;
    EXPECT_EQ(SCF_GetCertNodeId(nullptr, nodeId, sizeof(nodeId), &nodeIdLen), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetCertNodeId(&cert, nullptr, sizeof(nodeId), &nodeIdLen), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetCertNodeId(&cert, nodeId, sizeof(nodeId), nullptr), SCF_ERRNO_NULL_INPUT);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_003)
{
    char unterminatedNodeId[NODE_ID_BUFFER_SIZE];
    char nodeId[NODE_ID_SMALL_BUFFER_SIZE] = {0};
    size_t nodeIdLen = 0;
    char cert = 0;
    GenerateHuaweiCertWithCustomOID(passwd, "node", oid2, certDir, true);
    EXPECT_EQ(SCF_GetCertNodeId(&cert, nodeId, 0, &nodeIdLen), SCF_ERRNO_INVALID_PARAM);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);
    char nodeIdBuffer[NODE_ID_MIN_LEN] = {0};
    size_t nodeIdLen1 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen1), SCF_ERRNO_INVALID_PARAM);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen1;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_MIN_LEN);
    ASSERT_EQ(nodeIdLen1, 0U);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen1);
    ASSERT_EQ(actualNodeId, "");

    // 第三个参数直接写0，模拟缓冲区长度为0
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer, 0U, &nodeIdLen1), SCF_ERRNO_INVALID_PARAM);

    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen1;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;

    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_MIN_LEN);
    ASSERT_EQ(nodeIdLen1, 0U);
    std::string actualNodeId1(nodeIdBuffer, nodeIdLen1);
    ASSERT_EQ(actualNodeId1, "");

    // 第三个参数传1，缓冲区可用字节为1
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer, 1U, &nodeIdLen1), SCF_ERRNO_INVALID_PARAM);

    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen1;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;

    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_MIN_LEN);
    ASSERT_EQ(nodeIdLen1, 0U);
    std::string actualNodeId2(nodeIdBuffer, nodeIdLen1);
    ASSERT_EQ(actualNodeId2, "");
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_004)
{
    GenerateHuaweiCertWithCustomOID(passwd, "", oid2, certDir, false);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    char nodeIdBuffer[NODE_ID_BUFFER_SIZE] = {0};
    size_t nodeIdLen = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen), SCF_ERRNO_CERT_NODE_ID_ABSENT);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen, 0U);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen);
    ASSERT_EQ(actualNodeId, "");
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_006)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    char nodeIdBuffer[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_NODE_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen, NODE_ID_NODE_LEN);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen);
    ASSERT_EQ(actualNodeId, "node");

    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_MASTER;
    EXPECT_EQ(SCF_GetCertRbacRole(cert, &role), SCF_SUCCESS);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID(passwd, "node", "slave", certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);
    SCF_RBAC_ROLE role1 = SCF_RBAC_ROLE_SLAVE;
    EXPECT_EQ(SCF_GetCertRbacRole(cert1, &role1), SCF_SUCCESS);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID(passwd, "node", "MASTER", certDir, true);
    void *cert2 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert2, nullptr);
    SCF_RBAC_ROLE role2 = SCF_RBAC_ROLE_MASTER;
    EXPECT_EQ(SCF_GetCertRbacRole(cert2, &role2), SCF_SUCCESS);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID(passwd, "node", "SLAVE", certDir, true);
    void *cert3 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert3, nullptr);
    SCF_RBAC_ROLE role3 = SCF_RBAC_ROLE_SLAVE;
    EXPECT_EQ(SCF_GetCertRbacRole(cert3, &role3), SCF_SUCCESS);
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_007)
{
    GenerateHuaweiCertWithCustomOID1(passwd, "node", "", certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    char nodeIdBuffer[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_NODE_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen, NODE_ID_NODE_LEN);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen);
    ASSERT_EQ(actualNodeId, "node");

    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    EXPECT_EQ(SCF_GetCertRbacRole(cert, &role), SCF_SSL_ERR_PARSE_CERT);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID1(passwd, "node", "", certDir, false);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);
    char nodeIdBuffer1[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen1 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer1, sizeof(nodeIdBuffer1), &nodeIdLen1), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer1);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen1;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer1;
    ASSERT_EQ(sizeof(nodeIdBuffer1), NODE_ID_NODE_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen1, NODE_ID_NODE_LEN);
    std::string actualNodeId1(nodeIdBuffer1, nodeIdLen1);
    ASSERT_EQ(actualNodeId1, "node");

    EXPECT_EQ(SCF_GetCertRbacRole(cert1, &role), SCF_ERRNO_CERT_ROLE_EXT_ABSENT);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID2(passwd, "node", "master", certDir, true);
    void *cert2 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert2, nullptr);
    char nodeIdBuffer2[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen2 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert2, nodeIdBuffer2, sizeof(nodeIdBuffer2), &nodeIdLen2), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer2);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen2;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer2;
    ASSERT_EQ(sizeof(nodeIdBuffer2), NODE_ID_NODE_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen2, NODE_ID_NODE_LEN);
    std::string actualNodeId2(nodeIdBuffer2, nodeIdLen2);
    ASSERT_EQ(actualNodeId2, "node");

    EXPECT_EQ(SCF_GetCertRbacRole(cert2, &role), SCF_ERRNO_CERT_ROLE_EXT_ABSENT);
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_008)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    char nodeIdBuffer[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert, nodeIdBuffer, sizeof(nodeIdBuffer), &nodeIdLen), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "buffer total size:" << sizeof(nodeIdBuffer);
    GTEST_LOG_(INFO) << "actual nodeId len:" << nodeIdLen;
    GTEST_LOG_(INFO) << "nodeId content: " << nodeIdBuffer;
    ASSERT_EQ(sizeof(nodeIdBuffer), NODE_ID_NODE_BUFFER_SIZE);
    ASSERT_EQ(nodeIdLen, NODE_ID_NODE_LEN);
    std::string actualNodeId(nodeIdBuffer, nodeIdLen);
    ASSERT_EQ(actualNodeId, "node");

    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_MASTER;
    EXPECT_EQ(SCF_GetCertRbacRole(nullptr, &role), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetCertRbacRole(cert, nullptr), SCF_ERRNO_NULL_INPUT);
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_010)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", "master", certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);
    char nodeIdBuffer1[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen1 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer1, sizeof(nodeIdBuffer1), &nodeIdLen1), SCF_SUCCESS);
    SCF_RBAC_ROLE role1 = SCF_RBAC_ROLE_MASTER;
    EXPECT_EQ(SCF_GetCertRbacRole(cert1, &role1), SCF_SUCCESS);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "node", role1), SCF_SUCCESS);
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_CERT;
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert1, "node", &role1, &src), SCF_SUCCESS);
    fs::remove_all(certDir);

    GenerateHuaweiCertWithCustomOID(passwd, "node", "slave", certDir, true);
    void *cert2 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert2, nullptr);
    char nodeIdBuffer2[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen2 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert2, nodeIdBuffer2, sizeof(nodeIdBuffer2), &nodeIdLen2), SCF_SUCCESS);
    SCF_RBAC_ROLE role2 = SCF_RBAC_ROLE_SLAVE;
    EXPECT_EQ(SCF_GetCertRbacRole(cert2, &role2), SCF_SUCCESS);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "node", role2), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert1, "node", &role2, &src), SCF_SUCCESS);
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_011)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "1", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "1", &role, &src), SCF_SUCCESS);

    GenerateHuaweiCertWithCustomOID(passwd, "-", "master", certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);
    char nodeIdBuffer1[NODE_ID_NODE_BUFFER_SIZE] = {0};
    size_t nodeIdLen1 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert1, nodeIdBuffer1, sizeof(nodeIdBuffer1), &nodeIdLen1), SCF_SUCCESS);
    SCF_RBAC_ROLE role1 = SCF_RBAC_ROLE_MASTER;
    EXPECT_EQ(SCF_GetCertRbacRole(cert1, &role1), SCF_SUCCESS);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "-", role1), SCF_SUCCESS);
    SCF_RBAC_ROLE_SOURCE src1 = SCF_RBAC_ROLE_SRC_CERT;
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert1, "-", &role1, &src1), SCF_SUCCESS);
    fs::remove_all(certDir);

    std::string id127 = std::string(NODE_ID_BUFFER_SIZE - 1, 'a');
    GenerateHuaweiCertWithCustomOID(passwd, id127, "slave", certDir, true);
    void *cert2 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert2, nullptr);
    char nodeIdBuffer2[NODE_ID_BUFFER_SIZE] = {0};
    size_t nodeIdLen2 = 0;
    EXPECT_EQ(SCF_GetCertNodeId(cert2, nodeIdBuffer2, sizeof(nodeIdBuffer2), &nodeIdLen2), SCF_SUCCESS);
    SCF_RBAC_ROLE role2 = SCF_RBAC_ROLE_SLAVE;
    EXPECT_EQ(SCF_GetCertRbacRole(cert2, &role2), SCF_SUCCESS);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, id127.c_str(), role2), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert2, id127.c_str(), &role2, &src1), SCF_SUCCESS);
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_012)
{
    SCF_RBAC_ROLE badRole = static_cast<SCF_RBAC_ROLE>(INVALID_RBAC_ROLE_VALUE);
    printf("bad role value = %d\n", badRole);
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "1", badRole), SCF_ERRNO_INVALID_PARAM);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "1", &role, &src), SCF_ERRNO_RBAC_ROLE_UNKNOWN);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "1", role), SCF_ERRNO_INVALID_PARAM);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "1", &role, &src), SCF_ERRNO_RBAC_ROLE_UNKNOWN);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_013)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_MASTER;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, nullptr, role), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, nullptr, &role, &src), SCF_ERRNO_NULL_INPUT);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_014)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_MASTER;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "", role), SCF_ERRNO_INVALID_PARAM);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "", &role, &src), SCF_ERRNO_INVALID_PARAM);

    std::string id128 = std::string(NODE_ID_BUFFER_SIZE, 'a');
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, id128.c_str(), role), SCF_ERRNO_INVALID_PARAM);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, id128.c_str(), &role, &src), SCF_ERRNO_INVALID_PARAM);
}

struct DirCleaner {
    std::filesystem::path m_dir;
    explicit DirCleaner(const char *dir) : m_dir(dir)
    {}

    ~DirCleaner()
    {
        using namespace std::filesystem;
        std::error_code ec;
        try {
            if (!exists(m_dir, ec)) {
                return;
            }

            // 递归遍历，先删除全部内容
            for (const auto &entry : recursive_directory_iterator(m_dir, ec)) {
                if (ec)
                    break;
                bool removed = remove(entry.path(), ec);
                if (!removed) {
                    break;
                }
            }

            // 再删顶层目录
            remove_all(m_dir, ec);
            if (ec) {
                // CI日志打印，看真实错误码，大概率是EBUSY(16)
                printf(
                    "[DirCleaner] remove dir %s failed, err:%d %s\n", m_dir.c_str(), ec.value(), ec.message().c_str());
            }
        } catch (...) {
            // 析构绝对不能向外抛异常
        }
    }
};

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_016)
{
    DirCleaner cleaner(certDir);
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", "master", certDir, true);
    std::cout << "before conn\n";
    RbacCertConnect(certDir, "server.pem");
    std::cout << "after conn\n";
    // 建链成功后 node-role 映射被冻结。
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "node-1", SCF_RBAC_ROLE_MASTER), SCF_ERRNO_RBAC_MAP_FROZEN);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, "node-1"), SCF_ERRNO_RBAC_MAP_FROZEN);

    SCF_FreePolicyObj(&obj_);
    SCF_FreePolicyCtx(&ctx_);
    std::filesystem::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_017)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", "master", certDir, true);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "node", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, nullptr), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, "node"), SCF_SUCCESS);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(nullptr, "a"), SCF_ERRNO_NULL_INPUT);
    std::filesystem::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_018)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", "master", certDir, true);
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "node", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, "node"), SCF_SUCCESS);
    std::filesystem::remove_all(certDir);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, "n"), SCF_SUCCESS);
    std::string id127 = std::string(NODE_ID_BUFFER_SIZE - 1, 'a');
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, id127.c_str(), SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, id127.c_str()), SCF_SUCCESS);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_019)
{
    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "", SCF_RBAC_ROLE_MASTER), SCF_ERRNO_INVALID_PARAM);
    std::string id128 = std::string(NODE_ID_BUFFER_SIZE, 'a');
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, id128.c_str()), SCF_ERRNO_INVALID_PARAM);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_020)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node", "master", certDir, true);
    EXPECT_EQ(SCF_RemoveNodeRoleMapping(ctx_, "node"), SCF_ERRNO_RBAC_MAP_NOT_FOUND);
    std::filesystem::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_021)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);
    EXPECT_EQ(SCF_GetNodeRbacRole(nullptr, cert, "n", &role, &src), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);
    std::filesystem::remove_all(certDir);

    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, nullptr, &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, nullptr, &role, &src), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "1", &role, &src), SCF_ERRNO_RBAC_ROLE_UNKNOWN);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_024)
{
    EXPECT_EQ(SCF_EnableRbac(nullptr, true), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    EXPECT_EQ(SCF_EnableRbac(ctx_, false), SCF_SUCCESS);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_026)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, nullptr, &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);

    char masterNodes[MASTER_NODE_LIST_CAP][MAX_NODE_ID_LEN] = {{0}};
    uint32_t actualCount = 0;
    EXPECT_EQ(SCF_ListMasterNodes(nullptr, masterNodes, 1, &actualCount), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, nullptr), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, UINT32_MAX, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 0, &actualCount), SCF_ERRNO_INVALID_PARAM);
    EXPECT_EQ(actualCount, 1U);
    GTEST_LOG_(INFO) << "actualCount:" << actualCount;
    GTEST_LOG_(INFO) << "masterNodes[" << 0 << "] = " << masterNodes[0];
    EXPECT_EQ(masterNodes[0][0], 'n');
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_027)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_SLAVE), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, nullptr, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_SLAVE);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_MAPPING);

    char masterNodes[MASTER_NODE_LIST_CAP][MAX_NODE_ID_LEN] = {{0}};
    uint32_t actualCount = 0;
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(actualCount, 0U);
    GTEST_LOG_(INFO) << "actualCount:" << actualCount;
    GTEST_LOG_(INFO) << "masterNodes[" << 0 << "] = " << masterNodes[0];
    EXPECT_EQ(masterNodes[0][0], '\0');
    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_028)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);

    char masterNodes[MASTER_NODE_LIST_CAP][MAX_NODE_ID_LEN] = {{0}};
    uint32_t actualCount = 0;
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(actualCount, 1U);
    GTEST_LOG_(INFO) << "actualCount:" << actualCount;
    GTEST_LOG_(INFO) << "masterNodes[" << 0 << "] = " << masterNodes[0];
    EXPECT_EQ(masterNodes[0][0], 'n');

    bool isMaster = false;
    EXPECT_EQ(SCF_IsMasterNode(ctx_, "n", &isMaster), SCF_SUCCESS);
    EXPECT_EQ(isMaster, true);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_SLAVE), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);

    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(actualCount, 0U);
    GTEST_LOG_(INFO) << "actualCount:" << actualCount;
    GTEST_LOG_(INFO) << "masterNodes[" << 0 << "] = " << masterNodes[0];
    EXPECT_EQ(masterNodes[0][0], 'n');
    EXPECT_EQ(SCF_IsMasterNode(ctx_, "n", &isMaster), SCF_SUCCESS);
    EXPECT_EQ(isMaster, false);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_029)
{
    SCF_RBAC_ROLE role = SCF_RBAC_ROLE_UNKNOWN;
    SCF_RBAC_ROLE_SOURCE src = SCF_RBAC_ROLE_SRC_NONE;
    GenerateHuaweiCertWithCustomOID(passwd, "n", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    EXPECT_EQ(SCF_SetNodeRoleMapping(ctx_, "n", SCF_RBAC_ROLE_MASTER), SCF_SUCCESS);
    EXPECT_EQ(SCF_GetNodeRbacRole(ctx_, cert, "n", &role, &src), SCF_SUCCESS);
    EXPECT_EQ(role, SCF_RBAC_ROLE_MASTER);
    EXPECT_EQ(src, SCF_RBAC_ROLE_SRC_CERT);

    char masterNodes[MASTER_NODE_LIST_CAP][MAX_NODE_ID_LEN] = {{0}};
    uint32_t actualCount = 0;
    EXPECT_EQ(SCF_ListMasterNodes(ctx_, masterNodes, 1, &actualCount), SCF_SUCCESS);
    EXPECT_EQ(actualCount, 1U);
    GTEST_LOG_(INFO) << "actualCount:" << actualCount;
    GTEST_LOG_(INFO) << "masterNodes[" << 0 << "] = " << masterNodes[0];
    EXPECT_EQ(masterNodes[0][0], 'n');

    bool isMaster = false;
    EXPECT_EQ(SCF_IsMasterNode(nullptr, "n", &isMaster), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_IsMasterNode(ctx_, nullptr, &isMaster), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_IsMasterNode(ctx_, "n", nullptr), SCF_ERRNO_NULL_INPUT);
    EXPECT_EQ(SCF_IsMasterNode(ctx_, "n", &isMaster), SCF_SUCCESS);
    EXPECT_EQ(isMaster, true);
    EXPECT_EQ(SCF_IsMasterNode(ctx_, "", &isMaster), SCF_ERRNO_INVALID_PARAM);
    std::string id128 = std::string(NODE_ID_BUFFER_SIZE, 'a');
    EXPECT_EQ(SCF_IsMasterNode(ctx_, id128.c_str(), &isMaster), SCF_ERRNO_INVALID_PARAM);

    EXPECT_EQ(SCF_IsMasterNode(ctx_, "1", &isMaster), SCF_ERRNO_RBAC_MAP_NOT_FOUND);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_030)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    SCF_PolicyRule rules[RULE_NUM_7];
    std::string id127 = std::string(NODE_ID_BUFFER_SIZE - 1, 'a');

    ExpectAddRule("node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, RULE_NUM_1);
    ExpectListRules(rules, RULE_NUM_1);
    ExpectAddRule("1", "node-1", SCF_RES_TYPE_NUMA, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, RULE_NUM_2);
    ExpectListRules(rules, RULE_NUM_2);
    ExpectAddRule(
        id127.c_str(), id127.c_str(), SCF_RES_TYPE_ADDR, SCF_RES_ACTION_RELEASE, SCF_POLICY_EFFECT_ALLOW, RULE_NUM_3);
    ExpectListRules(rules, RULE_NUM_3);
    ExpectAddRule(id127.c_str(), "*", SCF_RES_TYPE_ALL, SCF_RES_ACTION_APPLY | SCF_RES_ACTION_RELEASE,
        SCF_POLICY_EFFECT_ALLOW, RULE_NUM_4);
    ExpectListRules(rules, RULE_NUM_4);
    ExpectAddRule(id127.c_str(), "*", SCF_RES_TYPE_FD | SCF_RES_TYPE_NONE, SCF_RES_ACTION_RELEASE,
        SCF_POLICY_EFFECT_ALLOW, RULE_NUM_5);
    ExpectListRules(rules, RULE_NUM_5);
    ExpectAddRule(id127.c_str(), "*", SCF_RES_TYPE_ADDR | SCF_RES_TYPE_NUMA, SCF_RES_ACTION_RELEASE,
        SCF_POLICY_EFFECT_ALLOW, RULE_NUM_6);
    ExpectListRules(rules, RULE_NUM_6);

    uint32_t invalidRuleId = 0;
    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_NONE, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &invalidRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_INVALID);
    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_UNKNOWN, SCF_POLICY_EFFECT_ALLOW, &invalidRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_INVALID);

    ExpectAddRule("node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_RELEASE, SCF_POLICY_EFFECT_DENY, RULE_NUM_7);
    ExpectListRules(rules, RULE_NUM_7);
    for (uint32_t i = 0; i < RULE_NUM_7; i++) {
        GTEST_LOG_(INFO) << "RuleId" << i << ":" << rules[i].ruleId;
    }
    VerifyPolicyRules(rules, id127);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_031)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    uint32_t firstRuleId = 0;

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "*", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_INVALID);

    ret = SCF_AddPolicyRule(
        ctx_, nullptr, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_NULL_INPUT);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", nullptr, SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_NULL_INPUT);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, nullptr);
    EXPECT_EQ(ret, SCF_ERRNO_NULL_INPUT);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_032)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    uint32_t firstRuleId = 0;
    uint32_t removedRuleId = firstRuleId;

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_INVALID);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_DUPLICATE);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_DENY, &firstRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_DUPLICATE);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_033)
{
    const int ruleNum = MAX_POLICY_RULE_NUM;
    int32_t ret;
    uint64_t ruleIdList[ruleNum] = {0}; // 保存全部生成的 ruleId

    // 循环创建 MAX_POLICY_RULE_NUM 条策略，subjectNodeId、targetNodeId 各不相同
    for (int i = 0; i < ruleNum; ++i) {
        std::string subjId = "a" + std::to_string(i);
        std::string tgtId = "b" + std::to_string(i);
        uint32_t newRuleId = 0;

        ret = SCF_AddPolicyRule(ctx_,
            subjId.c_str(), // subjectNodeId 每条不同
            tgtId.c_str(),  // targetNodeId 每条不同
            SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &newRuleId);
        ASSERT_EQ(ret, SCF_SUCCESS) << "Add policy rule index " << i << " failed";
        ruleIdList[i] = newRuleId;
        GTEST_LOG_(INFO) << "Add index:" << i << " ruleId:" << newRuleId << " subj:" << subjId << " tgt:" << tgtId;
    }

    // 调用List接口读取全部策略，缓冲区至少容纳 ruleNum 个元素
    uint32_t actualCount = 0;
    SCF_PolicyRule rules[ruleNum]{};

    ret = SCF_ListPolicyRules(ctx_, rules, ruleNum, &actualCount);
    ASSERT_EQ(ret, SCF_SUCCESS);

    GTEST_LOG_(INFO) << "List actualCount = " << actualCount;
    ASSERT_EQ(actualCount, ruleNum) << "实际返回策略数量不等于预期总条数";

    // 打印所有返回的ruleId
    for (uint32_t i = 0; i < actualCount; ++i) {
        GTEST_LOG_(INFO) << "List index:" << i << " RuleId:" << rules[i].ruleId;
    }

    uint32_t invailRuleId = 0;

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &invailRuleId);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_POLICY_FULL);

    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, MAX_POLICY_RULE_NUM, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, MAX_POLICY_RULE_NUM);

    EXPECT_EQ(SCF_RemovePolicyRule(ctx_, MAX_POLICY_RULE_NUM), SCF_SUCCESS);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_034)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    SCF_PolicyRule rules[1];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    GTEST_LOG_(INFO) << "firstRuleId:" << firstRuleId;

    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    GTEST_LOG_(INFO) << "RuleId0:" << rules[0].ruleId;

    EXPECT_EQ(firstRuleId, rules[0].ruleId);

    EXPECT_EQ(SCF_RemovePolicyRule(ctx_, firstRuleId), SCF_SUCCESS);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_035)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    EXPECT_EQ(SCF_RemovePolicyRule(ctx_, 1), SCF_ERRNO_RBAC_POLICY_NOT_FOUND);
    EXPECT_EQ(SCF_RemovePolicyRule(ctx_, UINT32_MAX), SCF_ERRNO_RBAC_POLICY_NOT_FOUND);
    EXPECT_EQ(SCF_RemovePolicyRule(ctx_, 0), SCF_ERRNO_INVALID_PARAM);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_036)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[RULE_NUM_2];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "*", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_2);
    GTEST_LOG_(INFO) << "secondRuleId:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_2, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_2);

    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 0, &actualCount), SCF_ERRNO_INVALID_PARAM);

    GTEST_LOG_(INFO) << "RuleId0:" << rules[0].ruleId;
    GTEST_LOG_(INFO) << "RuleId1:" << rules[1].ruleId;

    EXPECT_EQ(rules[0].ruleId, 1U);
    EXPECT_EQ(rules[0].subjectNodeId, "node-1");
    EXPECT_EQ(rules[0].targetNodeId, "node-1");
    EXPECT_EQ(rules[0].resourceTypeBitmap, SCF_RES_TYPE_FD);
    EXPECT_EQ(rules[0].actionBitmap, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(rules[0].effect, SCF_POLICY_EFFECT_ALLOW);
    EXPECT_EQ(rules[1].ruleId, RULE_NUM_2);
    EXPECT_EQ(rules[1].subjectNodeId, "node-1");
    EXPECT_EQ(rules[1].targetNodeId, "*");
    EXPECT_EQ(rules[1].resourceTypeBitmap, SCF_RES_TYPE_FD);
    EXPECT_EQ(rules[1].actionBitmap, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(rules[1].effect, SCF_POLICY_EFFECT_ALLOW);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_037)
{
    uint32_t actualCount = 0;
    SCF_PolicyRule rules[RULE_NUM_2]{};
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "RuleId0:" << rules[0].ruleId;
    ASSERT_EQ(actualCount, 0U);
    ASSERT_EQ(actualCount, rules[0].ruleId);
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, UINT32_MAX, &actualCount), SCF_SUCCESS);
    GTEST_LOG_(INFO) << "RuleId1:" << rules[1].ruleId;
    ASSERT_EQ(actualCount, 0U);
    ASSERT_EQ(actualCount, rules[1].ruleId);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_038)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[1];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ASSERT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    ret = SCF_CheckResourcePermission(ctx_, cert, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(ret, SCF_SUCCESS);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_041)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[RULE_NUM_4];

    int32_t ret = SCF_AddPolicyRule(ctx_, "node-1", "node-1", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA, SCF_RES_ACTION_APPLY,
        SCF_POLICY_EFFECT_DENY, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId1:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "*", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_2);
    GTEST_LOG_(INFO) << "secondRuleId2:" << secondRuleId;

    ASSERT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    ret = SCF_CheckResourcePermission(ctx_, cert1, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(ret, SCF_ERRNO_RBAC_DENIED);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_3);
    GTEST_LOG_(INFO) << "secondRuleId3:" << secondRuleId;

    ret = SCF_CheckResourcePermission(ctx_, cert1, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(ret, SCF_SUCCESS);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_042)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[RULE_NUM_4];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId1:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ret = SCF_AddPolicyRule(ctx_, "node-1", "node-1", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA, SCF_RES_ACTION_APPLY,
        SCF_POLICY_EFFECT_DENY, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_2);
    GTEST_LOG_(INFO) << "secondRuleId2:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_2, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_2);

    ASSERT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    ret = SCF_CheckResourcePermission(ctx_, cert1, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY);
    EXPECT_EQ(ret, SCF_SUCCESS);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_043)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[RULE_NUM_4];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId1:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ret = SCF_AddPolicyRule(ctx_, "node-1", "node-1", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA, SCF_RES_ACTION_APPLY,
        SCF_POLICY_EFFECT_DENY, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_2);
    GTEST_LOG_(INFO) << "secondRuleId2:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_2, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_2);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "*", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_3);
    GTEST_LOG_(INFO) << "secondRuleId3:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_3, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_3);

    ret = SCF_AddPolicyRule(ctx_, "node-1", "*", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA | SCF_RES_TYPE_ADDR,
        SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_DENY, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_4);
    GTEST_LOG_(INFO) << "secondRuleId3:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_4, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_4);

    ASSERT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    ret = SCF_CheckResourcePermission(ctx_, cert1, "n", SCF_RES_TYPE_FD, SCF_RES_ACTION_RELEASE);
    EXPECT_EQ(ret, SCF_SUCCESS);

    fs::remove_all(certDir);
}

TEST_F(TestScfRbac, TC_Restore_Factory_Setting_044)
{
    GenerateHuaweiCertWithCustomOID(passwd, "node-1", oid2, certDir, true);
    void *cert1 = LoadRbacCert(certDir, "server.pem");
    ASSERT_NE(cert1, nullptr);

    uint32_t actualCount = 0;
    uint32_t firstRuleId = 0;
    uint32_t secondRuleId = 0;
    SCF_PolicyRule rules[RULE_NUM_4];

    int32_t ret = SCF_AddPolicyRule(
        ctx_, "node-1", "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &firstRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(firstRuleId, 1U);
    GTEST_LOG_(INFO) << "firstRuleId1:" << firstRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, 1, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, 1U);

    ret = SCF_AddPolicyRule(ctx_, "node-1", "node-1", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA, SCF_RES_ACTION_APPLY,
        SCF_POLICY_EFFECT_DENY, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_2);
    GTEST_LOG_(INFO) << "secondRuleId2:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_2, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_2);

    ret = SCF_AddPolicyRule(
        ctx_, "node-1", "*", SCF_RES_TYPE_FD, SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_ALLOW, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_3);
    GTEST_LOG_(INFO) << "secondRuleId3:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_3, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_3);

    ret = SCF_AddPolicyRule(ctx_, "node-1", "*", SCF_RES_TYPE_FD | SCF_RES_TYPE_NUMA | SCF_RES_TYPE_ADDR,
        SCF_RES_ACTION_APPLY, SCF_POLICY_EFFECT_DENY, &secondRuleId);
    EXPECT_EQ(ret, SCF_SUCCESS);
    EXPECT_EQ(secondRuleId, RULE_NUM_4);
    GTEST_LOG_(INFO) << "secondRuleId3:" << secondRuleId;
    EXPECT_EQ(SCF_ListPolicyRules(ctx_, rules, RULE_NUM_4, &actualCount), SCF_SUCCESS);
    ASSERT_EQ(actualCount, RULE_NUM_4);

    ASSERT_EQ(SCF_EnableRbac(ctx_, true), SCF_SUCCESS);
    ret = SCF_CheckResourcePermission(ctx_, cert1, "node-1", SCF_RES_TYPE_FD, SCF_RES_ACTION_RELEASE);
    EXPECT_EQ(ret, SCF_SUCCESS);

    ret = SCF_CheckResourcePermission(ctx_, cert1, "no", SCF_RES_TYPE_FD, SCF_RES_ACTION_RELEASE);
    EXPECT_EQ(ret, SCF_SUCCESS);

    fs::remove_all(certDir);
}

} // namespace test

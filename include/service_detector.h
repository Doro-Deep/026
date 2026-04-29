/**
 * @file service_detector.h
 * @brief 服务探测模块头文件
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本模块负责识别开放端口上运行的服务及其版本号，包括：
 * 1. Banner抓取（服务发送的欢迎信息）
 * 2. 主动探测（发送探测包并分析响应）
 * 3. 指纹匹配（基于已知服务特征）
 * 4. 常见服务的特殊探测逻辑
 * 
 * 服务识别流程：
 * 1. 尝试接收服务主动发送的Banner
 * 2. 根据端口号匹配知名服务
 * 3. 发送针对特定服务的探测包
 * 4. 分析响应，进行指纹匹配
 * 5. 返回最可能的服务和版本信息
 * 
 * @note
 * - 服务识别需要更多的时间和网络交互
 * - 某些服务可能不会发送Banner或响应探测
 * - 版本识别准确率依赖于指纹数据库的完整性
 */

#ifndef PORTSCANNER_SERVICE_DETECTOR_H
#define PORTSCANNER_SERVICE_DETECTOR_H

#include "types.h"
#include "network_utils.h"
#include <regex>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#endif

namespace portscanner {

// ============================================================================
//  服务探测结果结构体
// ============================================================================

/**
 * @struct ServiceDetectionResult
 * @brief 服务探测结果结构体
 * @details 存储服务探测的完整结果
 */
struct ServiceDetectionResult {
    std::string service_name;          ///< 服务名称
    std::string service_version;       ///< 服务版本
    std::string product;               ///< 产品名称
    std::string vendor;                ///< 厂商
    std::string operating_system;      ///< 操作系统信息
    std::string device_type;           ///< 设备类型
    std::string banner;                ///< 原始Banner信息
    std::string detection_method;      ///< 探测方法
    int confidence;                     ///< 置信度（0-100）
    
    ServiceDetectionResult()
        : confidence(0)
    {}
};

// ============================================================================
//  服务指纹定义
// ============================================================================

/**
 * @struct ServiceProbe
 * @brief 服务探测包结构体
 * @details 定义用于探测特定服务的数据包
 */
struct ServiceProbe {
    std::string probe_name;            ///< 探测名称
    std::string payload;               ///< 探测数据载荷
    bool is_hex;                        ///< 载荷是否为十六进制格式
    int timeout_ms;                     ///< 超时时间
    int priority;                       ///< 优先级
    
    ServiceProbe()
        : is_hex(false)
        , timeout_ms(5000)
        , priority(100)
    {}
};

/**
 * @struct ServiceMatchRule
 * @brief 服务匹配规则结构体
 * @details 定义用于匹配服务响应的规则
 */
struct ServiceMatchRule {
    std::string service_name;          ///< 服务名称
    std::string regex_pattern;         ///< 正则表达式模式
    std::string version_group;         ///< 版本号捕获组名称
    std::string product_group;         ///< 产品名称捕获组名称
    std::string info;                  ///< 附加信息
    int confidence;                     ///< 置信度
    
    ServiceMatchRule()
        : confidence(80)
    {}
};

/**
 * @struct ServiceFingerprint
 * @brief 完整的服务指纹结构体
 * @details 包含探测包和匹配规则
 */
struct ServiceFingerprint {
    std::string service_name;          ///< 服务名称
    std::vector<uint16_t> default_ports; ///< 默认端口列表
    std::vector<ServiceProbe> probes;  ///< 探测包列表
    std::vector<ServiceMatchRule> match_rules; ///< 匹配规则列表
    std::string description;           ///< 服务描述
    bool uses_tls;                      ///< 是否使用TLS/SSL
    
    ServiceFingerprint()
        : uses_tls(false)
    {}
};

// ============================================================================
//  服务探测器类
// ============================================================================

/**
 * @class ServiceDetector
 * @brief 服务探测器类
 * @details 负责执行服务识别和版本探测
 */
class ServiceDetector {
public:
    // ========================================================================
    //  构造与析构
    // ========================================================================
    
    /**
     * @brief 构造函数
     */
    ServiceDetector();
    
    /**
     * @brief 析构函数
     */
    ~ServiceDetector() = default;
    
    // ========================================================================
    //  指纹数据库管理
    // ========================================================================
    
    /**
     * @brief 从文件加载指纹数据库
     * @param file_path 文件路径
     * @return true 加载成功
     * @return false 加载失败
     */
    bool loadFingerprints(const std::string& file_path);
    
    /**
     * @brief 从字符串加载指纹数据库（JSON格式）
     * @param json_string JSON字符串
     * @return true 加载成功
     * @return false 加载失败
     */
    bool loadFingerprintsFromString(const std::string& json_string);
    
    /**
     * @brief 添加自定义指纹
     * @param fingerprint 指纹结构体
     */
    void addFingerprint(const ServiceFingerprint& fingerprint);
    
    /**
     * @brief 获取所有已加载的指纹
     * @return const std::vector<ServiceFingerprint>& 指纹列表
     */
    const std::vector<ServiceFingerprint>& getFingerprints() const {
        return m_fingerprints;
    }
    
    // ========================================================================
    //  服务探测方法
    // ========================================================================
    
    /**
     * @brief 探测服务（主要接口）
     * @param ip 目标IP地址
     * @param port 目标端口
     * @param protocol 协议类型（"tcp" 或 "udp"）
     * @param timeout_ms 超时时间（毫秒）
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectService(const std::string& ip,
                                           uint16_t port,
                                           const std::string& protocol = "tcp",
                                           int timeout_ms = 5000);
    
    /**
     * @brief 仅抓取Banner
     * @param ip 目标IP地址
     * @param port 目标端口
     * @param timeout_ms 超时时间（毫秒）
     * @return std::string Banner内容
     */
    std::string grabBanner(const std::string& ip,
                             uint16_t port,
                             int timeout_ms = 5000);
    
    /**
     * @brief 根据端口号获取已知服务名称
     * @param port 端口号
     * @param protocol 协议类型
     * @return std::string 服务名称
     */
    std::string getServiceByPort(uint16_t port, 
                                   const std::string& protocol = "tcp");
    
    // ========================================================================
    //  探测选项配置
    // ========================================================================
    
    /**
     * @brief 设置是否启用主动探测
     * @param enabled 是否启用
     */
    void setActiveProbingEnabled(bool enabled) {
        m_active_probing_enabled = enabled;
    }
    
    /**
     * @brief 检查是否启用主动探测
     * @return true 已启用
     * @return false 未启用
     */
    bool isActiveProbingEnabled() const {
        return m_active_probing_enabled;
    }
    
    /**
     * @brief 设置是否使用知名端口映射
     * @param enabled 是否启用
     */
    void setUseWellKnownPorts(bool enabled) {
        m_use_well_known_ports = enabled;
    }
    
    /**
     * @brief 设置最大探测尝试次数
     * @param attempts 尝试次数
     */
    void setMaxProbeAttempts(int attempts) {
        m_max_probe_attempts = attempts;
    }
    
    /**
     * @brief 获取最大探测尝试次数
     * @return int 尝试次数
     */
    int getMaxProbeAttempts() const {
        return m_max_probe_attempts;
    }

private:
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    std::vector<ServiceFingerprint> m_fingerprints;    ///< 指纹数据库
    bool m_active_probing_enabled;                      ///< 是否启用主动探测
    bool m_use_well_known_ports;                        ///< 是否使用知名端口映射
    int m_max_probe_attempts;                           ///< 最大探测尝试次数
    
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 初始化默认指纹数据库
     */
    void initializeDefaultFingerprints();
    
    /**
     * @brief 通过TCP连接抓取Banner
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return std::string Banner内容
     */
    std::string grabTCPBanner(const std::string& ip,
                                uint16_t port,
                                int timeout_ms);
    
    /**
     * @brief 使用特定探测包探测服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param probe 探测包
     * @param timeout_ms 超时时间
     * @return std::string 响应内容
     */
    std::string probeService(const std::string& ip,
                               uint16_t port,
                               const ServiceProbe& probe,
                               int timeout_ms);
    
    /**
     * @brief 匹配服务响应
     * @param response 响应内容
     * @param fingerprint 服务指纹
     * @param result [out] 探测结果
     * @return true 匹配成功
     * @return false 匹配失败
     */
    bool matchResponse(const std::string& response,
                        const ServiceFingerprint& fingerprint,
                        ServiceDetectionResult& result);
    
    /**
     * @brief 解析版本字符串
     * @param banner Banner内容
     * @param service_name 服务名称
     * @return std::string 版本号
     */
    std::string parseVersion(const std::string& banner,
                               const std::string& service_name);
    
    // ========================================================================
    //  特定服务的探测方法
    // ========================================================================
    
    /**
     * @brief 探测HTTP服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectHTTPService(const std::string& ip,
                                                uint16_t port,
                                                int timeout_ms);
    
    /**
     * @brief 探测SSH服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectSSHService(const std::string& ip,
                                               uint16_t port,
                                               int timeout_ms);
    
    /**
     * @brief 探测FTP服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectFTPService(const std::string& ip,
                                               uint16_t port,
                                               int timeout_ms);
    
    /**
     * @brief 探测SMTP服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectSMTPService(const std::string& ip,
                                                uint16_t port,
                                                int timeout_ms);
    
    /**
     * @brief 探测MySQL服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectMySQLService(const std::string& ip,
                                                 uint16_t port,
                                                 int timeout_ms);
    
    /**
     * @brief 探测Redis服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectRedisService(const std::string& ip,
                                                 uint16_t port,
                                                 int timeout_ms);
    
    /**
     * @brief 探测MongoDB服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectMongoDBService(const std::string& ip,
                                                   uint16_t port,
                                                   int timeout_ms);
    
    /**
     * @brief 探测DNS服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectDNSService(const std::string& ip,
                                               uint16_t port,
                                               int timeout_ms);
    
    /**
     * @brief 探测Telnet服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectTelnetService(const std::string& ip,
                                                  uint16_t port,
                                                  int timeout_ms);
    
    /**
     * @brief 探测POP3服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectPOP3Service(const std::string& ip,
                                                uint16_t port,
                                                int timeout_ms);
    
    /**
     * @brief 探测IMAP服务
     * @param ip 目标IP
     * @param port 目标端口
     * @param timeout_ms 超时时间
     * @return ServiceDetectionResult 探测结果
     */
    ServiceDetectionResult detectIMAPService(const std::string& ip,
                                                uint16_t port,
                                                int timeout_ms);
};

// ============================================================================
//  服务探测器单例访问
// ============================================================================

/**
 * @brief 获取服务探测器单例
 * @return ServiceDetector& 服务探测器引用
 */
inline ServiceDetector& getServiceDetector() {
    static ServiceDetector instance;
    return instance;
}

} // namespace portscanner

#endif // PORTSCANNER_SERVICE_DETECTOR_H

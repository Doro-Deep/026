/**
 * @file network_utils.h
 * @brief 网络工具模块头文件
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本模块提供基础的网络操作功能，包括：
 * 1. Socket操作封装
 * 2. IP地址解析和验证
 * 3. 网络数据包构造
 * 4. TCP/UDP协议相关操作
 * 5. ICMP协议操作（用于存活检测）
 * 
 * 跨平台支持：
 * - Windows: 使用Winsock2 API
 * - Linux/Unix: 使用POSIX socket API
 * 
 * @note
 * - 所有网络操作都进行了错误处理
 * - Socket操作是非阻塞的以支持超时控制
 * - 支持IPv4和IPv6
 */

#ifndef PORTSCANNER_NETWORK_UTILS_H
#define PORTSCANNER_NETWORK_UTILS_H

#include "types.h"
#include <cstring>
#include <stdexcept>
#include <random>
#include <arpa/inet.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/time.h>
#endif

namespace portscanner {

// ============================================================================
//  平台兼容定义
// ============================================================================

#ifdef _WIN32
using SocketType = SOCKET;
constexpr SocketType INVALID_SOCKET_VALUE = INVALID_SOCKET;
constexpr int SOCKET_ERROR_VALUE = SOCKET_ERROR;
#else
using SocketType = int;
constexpr SocketType INVALID_SOCKET_VALUE = -1;
constexpr int SOCKET_ERROR_VALUE = -1;
#endif

// ============================================================================
//  网络异常类
// ============================================================================

/**
 * @class NetworkException
 * @brief 网络操作异常类
 * @details 当网络操作失败时抛出
 */
class NetworkException : public std::runtime_error {
public:
    explicit NetworkException(const std::string& message)
        : std::runtime_error(message) {}
    
    NetworkException(const std::string& message, int error_code)
        : std::runtime_error(message + " (Error code: " + std::to_string(error_code) + ")") {}
};

// ============================================================================
//  TCP头部结构体
// ============================================================================

/**
 * @struct TcpHeader
 * @brief TCP协议头部结构体
 * @details 定义TCP数据包的头部格式，用于构造原始TCP数据包
 */
struct TcpHeader {
    uint16_t th_sport;     ///< 源端口
    uint16_t th_dport;     ///< 目标端口
    uint32_t th_seq;       ///< 序列号
    uint32_t th_ack;       ///< 确认号
    uint8_t  th_offx2;     ///< 数据偏移（4位）+ 保留位（6位）
    uint8_t  th_flags;     ///< 标志位
    uint16_t th_win;       ///< 窗口大小
    uint16_t th_sum;       ///< 校验和
    uint16_t th_urp;       ///< 紧急指针
    
    // TCP标志位定义
    static constexpr uint8_t TH_FIN = 0x01;  ///< FIN标志
    static constexpr uint8_t TH_SYN = 0x02;  ///< SYN标志
    static constexpr uint8_t TH_RST = 0x04;  ///< RST标志
    static constexpr uint8_t TH_PUSH = 0x08; ///< PUSH标志
    static constexpr uint8_t TH_ACK = 0x10;  ///< ACK标志
    static constexpr uint8_t TH_URG = 0x20;  ///< URG标志
    static constexpr uint8_t TH_ECE = 0x40;  ///< ECE标志
    static constexpr uint8_t TH_CWR = 0x80;  ///< CWR标志
};

// ============================================================================
//  UDP头部结构体
// ============================================================================

/**
 * @struct UdpHeader
 * @brief UDP协议头部结构体
 * @details 定义UDP数据包的头部格式
 */
struct UdpHeader {
    uint16_t uh_sport;     ///< 源端口
    uint16_t uh_dport;     ///< 目标端口
    uint16_t uh_ulen;      ///< 长度
    uint16_t uh_sum;       ///< 校验和
};

// ============================================================================
//  ICMP头部结构体
// ============================================================================

/**
 * @struct IcmpHeader
 * @brief ICMP协议头部结构体
 * @details 定义ICMP数据包的头部格式，用于Ping操作
 */
struct IcmpHeader {
    uint8_t  icmp_type;    ///< ICMP类型
    uint8_t  icmp_code;    ///< ICMP代码
    uint16_t icmp_sum;     ///< 校验和
    uint16_t icmp_id;      ///< 标识符
    uint16_t icmp_seq;     ///< 序列号
    
    // ICMP类型定义
    static constexpr uint8_t ICMP_ECHOREPLY = 0;     ///< 回显应答
    static constexpr uint8_t ICMP_DEST_UNREACH = 3;  ///< 目标不可达
    static constexpr uint8_t ICMP_ECHO = 8;           ///< 回显请求
    static constexpr uint8_t ICMP_TIME_EXCEEDED = 11; ///< 超时
};

// ============================================================================
//  IPv4伪头部结构体（用于计算TCP/UDP校验和）
// ============================================================================

/**
 * @struct IPv4PseudoHeader
 * @brief IPv4伪头部结构体
 * @details 用于计算TCP和UDP校验和的伪头部
 */
struct IPv4PseudoHeader {
    uint32_t ip_src;       ///< 源IP地址
    uint32_t ip_dst;       ///< 目标IP地址
    uint8_t  zero;         ///< 保留（0）
    uint8_t  protocol;     ///< 协议号
    uint16_t tcp_len;      ///< TCP长度
};

// ============================================================================
//  网络工具类
// ============================================================================

/**
 * @class NetworkUtils
 * @brief 网络工具类
 * @details 提供静态方法封装常见的网络操作
 */
class NetworkUtils {
public:
    // ========================================================================
    //  Socket初始化和清理
    // ========================================================================
    
    /**
     * @brief 初始化网络库
     * @details 在Windows上初始化Winsock，在Linux上不需要
     * @return true 初始化成功
     * @return false 初始化失败
     */
    static bool initializeNetwork();
    
    /**
     * @brief 清理网络库
     */
    static void cleanupNetwork();
    
    // ========================================================================
    //  IP地址处理
    // ========================================================================
    
    /**
     * @brief 验证IP地址格式
     * @param ip IP地址字符串
     * @return true 格式有效
     * @return false 格式无效
     */
    static bool isValidIP(const std::string& ip);
    
    /**
     * @brief 验证IPv4地址格式
     * @param ip IPv4地址字符串
     * @return true 格式有效
     * @return false 格式无效
     */
    static bool isValidIPv4(const std::string& ip);
    
    /**
     * @brief 验证IPv6地址格式
     * @param ip IPv6地址字符串
     * @return true 格式有效
     * @return false 格式无效
     */
    static bool isValidIPv6(const std::string& ip);
    
    /**
     * @brief 将IP地址字符串转换为网络字节序的整数
     * @param ip IP地址字符串
     * @return uint32_t 网络字节序的IP地址（IPv4）
     */
    static uint32_t ipToUint32(const std::string& ip);
    
    /**
     * @brief 将网络字节序的整数转换为IP地址字符串
     * @param ip 网络字节序的IP地址
     * @return std::string IP地址字符串
     */
    static std::string uint32ToIP(uint32_t ip);
    
    /**
     * @brief 解析域名到IP地址
     * @param hostname 域名
     * @return std::vector<std::string> IP地址列表
     */
    static std::vector<std::string> resolveHostname(const std::string& hostname);
    
    /**
     * @brief 获取本地IP地址
     * @return std::vector<std::string> 本地IP地址列表
     */
    static std::vector<std::string> getLocalIPs();
    
    // ========================================================================
    //  CIDR网段处理
    // ========================================================================
    
    /**
     * @brief 验证CIDR格式
     * @param cidr CIDR格式字符串（如 "192.168.1.0/24"）
     * @return true 格式有效
     * @return false 格式无效
     */
    static bool isValidCIDR(const std::string& cidr);
    
    /**
     * @brief 解析CIDR网段，获取所有IP地址
     * @param cidr CIDR格式字符串
     * @return std::vector<std::string> IP地址列表
     */
    static std::vector<std::string> parseCIDR(const std::string& cidr);
    
    /**
     * @brief 获取网段中的第一个IP地址
     * @param cidr CIDR格式字符串
     * @return std::string 第一个IP地址
     */
    static std::string getNetworkAddress(const std::string& cidr);
    
    /**
     * @brief 获取网段中的广播地址
     * @param cidr CIDR格式字符串
     * @return std::string 广播地址
     */
    static std::string getBroadcastAddress(const std::string& cidr);
    
    /**
     * @brief 检查IP是否在指定网段内
     * @param ip IP地址
     * @param cidr CIDR格式字符串
     * @return true 在网段内
     * @return false 不在网段内
     */
    static bool isIPInRange(const std::string& ip, const std::string& cidr);
    
    // ========================================================================
    //  Socket操作
    // ========================================================================
    
    /**
     * @brief 创建TCP Socket
     * @param blocking 是否阻塞模式
     * @return SocketType Socket描述符
     */
    static SocketType createTCPSocket(bool blocking = false);
    
    /**
     * @brief 创建UDP Socket
     * @param blocking 是否阻塞模式
     * @return SocketType Socket描述符
     */
    static SocketType createUDPSocket(bool blocking = false);
    
    /**
     * @brief 创建原始Socket（需要管理员权限）
     * @param protocol 协议类型（IPPROTO_TCP, IPPROTO_UDP, IPPROTO_ICMP）
     * @return SocketType Socket描述符
     */
    static SocketType createRawSocket(int protocol);
    
    /**
     * @brief 关闭Socket
     * @param sock Socket描述符
     */
    static void closeSocket(SocketType sock);
    
    /**
     * @brief 设置Socket为非阻塞模式
     * @param sock Socket描述符
     * @return true 设置成功
     * @return false 设置失败
     */
    static bool setNonBlocking(SocketType sock);
    
    /**
     * @brief 设置Socket超时
     * @param sock Socket描述符
     * @param timeout_ms 超时时间（毫秒）
     * @return true 设置成功
     * @return false 设置失败
     */
    static bool setSocketTimeout(SocketType sock, int timeout_ms);
    
    /**
     * @brief 设置Socket选项（SO_REUSEADDR）
     * @param sock Socket描述符
     * @param reuse 是否允许地址重用
     * @return true 设置成功
     * @return false 设置失败
     */
    static bool setReuseAddr(SocketType sock, bool reuse = true);
    
    // ========================================================================
    //  连接操作
    // ========================================================================
    
    /**
     * @brief 非阻塞TCP连接（带超时）
     * @param sock Socket描述符
     * @param ip 目标IP地址
     * @param port 目标端口
     * @param timeout_ms 超时时间（毫秒）
     * @return true 连接成功
     * @return false 连接失败或超时
     */
    static bool connectWithTimeout(SocketType sock, 
                                     const std::string& ip,
                                     uint16_t port,
                                     int timeout_ms);
    
    /**
     * @brief 检查Socket是否可写（用于非阻塞连接检测）
     * @param sock Socket描述符
     * @param timeout_ms 超时时间（毫秒）
     * @return true Socket可写
     * @return false Socket不可写或超时
     */
    static bool isSocketWritable(SocketType sock, int timeout_ms);
    
    /**
     * @brief 检查Socket是否可读
     * @param sock Socket描述符
     * @param timeout_ms 超时时间（毫秒）
     * @return true Socket可读
     * @return false Socket不可读或超时
     */
    static bool isSocketReadable(SocketType sock, int timeout_ms);
    
    // ========================================================================
    //  数据收发
    // ========================================================================
    
    /**
     * @brief 发送数据
     * @param sock Socket描述符
     * @param data 数据缓冲区
     * @param size 数据大小
     * @param flags 发送标志
     * @return ssize_t 实际发送的字节数
     */
    static ssize_t sendData(SocketType sock, 
                              const void* data, 
                              size_t size,
                              int flags = 0);
    
    /**
     * @brief 接收数据
     * @param sock Socket描述符
     * @param buffer 接收缓冲区
     * @param size 缓冲区大小
     * @param flags 接收标志
     * @return ssize_t 实际接收的字节数
     */
    static ssize_t receiveData(SocketType sock,
                                 void* buffer,
                                 size_t size,
                                 int flags = 0);
    
    /**
     * @brief 带超时的接收数据
     * @param sock Socket描述符
     * @param buffer 接收缓冲区
     * @param size 缓冲区大小
     * @param timeout_ms 超时时间（毫秒）
     * @return ssize_t 实际接收的字节数
     */
    static ssize_t receiveWithTimeout(SocketType sock,
                                        void* buffer,
                                        size_t size,
                                        int timeout_ms);
    
    // ========================================================================
    //  数据包构造
    // ========================================================================
    
    /**
     * @brief 计算IP校验和
     * @param data 数据指针
     * @param len 数据长度
     * @return uint16_t 校验和
     */
    static uint16_t calculateChecksum(const void* data, int len);
    
    /**
     * @brief 计算TCP校验和
     * @param tcp_header TCP头部
     * @param src_ip 源IP
     * @param dst_ip 目标IP
     * @param payload 载荷数据
     * @param payload_len 载荷长度
     * @return uint16_t TCP校验和
     */
    static uint16_t calculateTCPChecksum(const TcpHeader& tcp_header,
                                            const std::string& src_ip,
                                            const std::string& dst_ip,
                                            const void* payload = nullptr,
                                            size_t payload_len = 0);
    
    /**
     * @brief 计算UDP校验和
     * @param udp_header UDP头部
     * @param src_ip 源IP
     * @param dst_ip 目标IP
     * @param payload 载荷数据
     * @param payload_len 载荷长度
     * @return uint16_t UDP校验和
     */
    static uint16_t calculateUDPChecksum(const UdpHeader& udp_header,
                                            const std::string& src_ip,
                                            const std::string& dst_ip,
                                            const void* payload = nullptr,
                                            size_t payload_len = 0);
    
    /**
     * @brief 构造SYN数据包
     * @param src_ip 源IP
     * @param src_port 源端口
     * @param dst_ip 目标IP
     * @param dst_port 目标端口
     * @param seq_num 序列号
     * @param win_size 窗口大小
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildSYNPacket(const std::string& src_ip,
                                                  uint16_t src_port,
                                                  const std::string& dst_ip,
                                                  uint16_t dst_port,
                                                  uint32_t seq_num,
                                                  uint16_t win_size = 65535);
    
    /**
     * @brief 构造FIN数据包
     * @param src_ip 源IP
     * @param src_port 源端口
     * @param dst_ip 目标IP
     * @param dst_port 目标端口
     * @param seq_num 序列号
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildFINPacket(const std::string& src_ip,
                                                  uint16_t src_port,
                                                  const std::string& dst_ip,
                                                  uint16_t dst_port,
                                                  uint32_t seq_num);
    
    /**
     * @brief 构造XMAS数据包（FIN+URG+PSH标志）
     * @param src_ip 源IP
     * @param src_port 源端口
     * @param dst_ip 目标IP
     * @param dst_port 目标端口
     * @param seq_num 序列号
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildXMASPacket(const std::string& src_ip,
                                                   uint16_t src_port,
                                                   const std::string& dst_ip,
                                                   uint16_t dst_port,
                                                   uint32_t seq_num);
    
    /**
     * @brief 构造NULL数据包（无标志位）
     * @param src_ip 源IP
     * @param src_port 源端口
     * @param dst_ip 目标IP
     * @param dst_port 目标端口
     * @param seq_num 序列号
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildNULLPacket(const std::string& src_ip,
                                                   uint16_t src_port,
                                                   const std::string& dst_ip,
                                                   uint16_t dst_port,
                                                   uint32_t seq_num);
    
    /**
     * @brief 构造ACK数据包
     * @param src_ip 源IP
     * @param src_port 源端口
     * @param dst_ip 目标IP
     * @param dst_port 目标端口
     * @param seq_num 序列号
     * @param ack_num 确认号
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildACKPacket(const std::string& src_ip,
                                                  uint16_t src_port,
                                                  const std::string& dst_ip,
                                                  uint16_t dst_port,
                                                  uint32_t seq_num,
                                                  uint32_t ack_num);
    
    /**
     * @brief 构造ICMP Echo请求数据包
     * @param id 标识符
     * @param seq 序列号
     * @param payload 载荷数据
     * @return std::vector<uint8_t> 构造的数据包
     */
    static std::vector<uint8_t> buildICMPEchoPacket(uint16_t id,
                                                       uint16_t seq,
                                                       const std::string& payload = "");
    
    // ========================================================================
    //  解析TCP响应
    // ========================================================================
    
    /**
     * @brief 解析TCP响应数据包
     * @param packet 数据包
     * @param src_ip [out] 源IP
     * @param dst_ip [out] 目标IP
     * @param src_port [out] 源端口
     * @param dst_port [out] 目标端口
     * @param flags [out] TCP标志位
     * @param seq_num [out] 序列号
     * @param ack_num [out] 确认号
     * @return true 解析成功
     * @return false 解析失败
     */
    static bool parseTCPResponse(const std::vector<uint8_t>& packet,
                                   std::string& src_ip,
                                   std::string& dst_ip,
                                   uint16_t& src_port,
                                   uint16_t& dst_port,
                                   uint8_t& flags,
                                   uint32_t& seq_num,
                                   uint32_t& ack_num);
    
    /**
     * @brief 解析ICMP响应数据包
     * @param packet 数据包
     * @param src_ip [out] 源IP
     * @param type [out] ICMP类型
     * @param code [out] ICMP代码
     * @param id [out] 标识符
     * @param seq [out] 序列号
     * @return true 解析成功
     * @return false 解析失败
     */
    static bool parseICMPResponse(const std::vector<uint8_t>& packet,
                                    std::string& src_ip,
                                    uint8_t& type,
                                    uint8_t& code,
                                    uint16_t& id,
                                    uint16_t& seq);
    
    // ========================================================================
    //  端口信息
    // ========================================================================
    
    /**
     * @brief 获取知名端口对应的服务名称
     * @param port 端口号
     * @param protocol 协议（"tcp" 或 "udp"）
     * @return std::string 服务名称
     */
    static std::string getWellKnownService(uint16_t port, 
                                             const std::string& protocol = "tcp");
    
    /**
     * @brief 获取所有知名端口映射
     * @return const std::map<uint16_t, std::string>& 端口到服务的映射
     */
    static const std::map<uint16_t, std::string>& getWellKnownPorts();
    
    // ========================================================================
    //  随机数生成
    // ========================================================================
    
    /**
     * @brief 生成随机端口号
     * @param min 最小值
     * @param max 最大值
     * @return uint16_t 随机端口号
     */
    static uint16_t generateRandomPort(uint16_t min = 1024, 
                                         uint16_t max = 65535);
    
    /**
     * @brief 生成随机序列号
     * @return uint32_t 随机序列号
     */
    static uint32_t generateRandomSeqNum();

private:
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    static std::map<uint16_t, std::string> s_well_known_ports; ///< 知名端口映射
    static bool s_initialized;                                     ///< 是否已初始化
    
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 初始化知名端口映射
     */
    static void initializeWellKnownPorts();
    
    /**
     * @brief 获取最后一个Socket错误码
     * @return int 错误码
     */
    static int getLastSocketError();
};

// ============================================================================
//  RAII Socket包装器
// ============================================================================

/**
 * @class SocketRAII
 * @brief Socket RAII包装器
 * @details 自动管理Socket的生命周期，确保在异常情况下也能正确关闭
 */
class SocketRAII {
public:
    /**
     * @brief 构造函数
     * @param sock Socket描述符
     */
    explicit SocketRAII(SocketType sock = INVALID_SOCKET_VALUE)
        : m_socket(sock) {}
    
    /**
     * @brief 析构函数，自动关闭Socket
     */
    ~SocketRAII() {
        if (m_socket != INVALID_SOCKET_VALUE) {
            NetworkUtils::closeSocket(m_socket);
        }
    }
    
    // 禁止拷贝
    SocketRAII(const SocketRAII&) = delete;
    SocketRAII& operator=(const SocketRAII&) = delete;
    
    // 允许移动
    SocketRAII(SocketRAII&& other) noexcept
        : m_socket(other.m_socket) {
        other.m_socket = INVALID_SOCKET_VALUE;
    }
    
    SocketRAII& operator=(SocketRAII&& other) noexcept {
        if (this != &other) {
            if (m_socket != INVALID_SOCKET_VALUE) {
                NetworkUtils::closeSocket(m_socket);
            }
            m_socket = other.m_socket;
            other.m_socket = INVALID_SOCKET_VALUE;
        }
        return *this;
    }
    
    /**
     * @brief 获取Socket描述符
     * @return SocketType Socket描述符
     */
    SocketType get() const { return m_socket; }
    
    /**
     * @brief 释放Socket的所有权
     * @return SocketType Socket描述符
     */
    SocketType release() {
        SocketType temp = m_socket;
        m_socket = INVALID_SOCKET_VALUE;
        return temp;
    }
    
    /**
     * @brief 重置Socket
     * @param sock 新的Socket描述符
     */
    void reset(SocketType sock = INVALID_SOCKET_VALUE) {
        if (m_socket != INVALID_SOCKET_VALUE) {
            NetworkUtils::closeSocket(m_socket);
        }
        m_socket = sock;
    }
    
    /**
     * @brief 检查Socket是否有效
     * @return true 有效
     * @return false 无效
     */
    bool isValid() const {
        return m_socket != INVALID_SOCKET_VALUE;
    }

private:
    SocketType m_socket;  ///< Socket描述符
};

} // namespace portscanner

#endif // PORTSCANNER_NETWORK_UTILS_H

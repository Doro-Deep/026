/**
 * @file types.h
 * @brief 端口扫描工具基础类型定义
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本文件定义了项目中使用的所有基础数据类型、枚举、结构体等。
 * 所有模块都应包含此头文件以确保类型一致性。
 * 
 * @note
 * - 所有枚举值使用显式赋值以便于序列化
 * - 结构体遵循内存对齐原则
 * - 使用标准整数类型确保跨平台兼容性
 */

#ifndef PORTSCANNER_TYPES_H
#define PORTSCANNER_TYPES_H

#include <cstdint>
#include <string>
#include <vector>
#include <map>
#include <chrono>
#include <memory>
#include <mutex>
#include <atomic>

namespace portscanner {

// ============================================================================
//  扫描类型枚举
// ============================================================================

/**
 * @enum ScanType
 * @brief 端口扫描类型枚举
 * @details 定义不同的端口扫描技术
 */
enum class ScanType : uint8_t {
    TCP_CONNECT = 0,      ///< TCP全连接扫描（最可靠，需要完整三次握手）
    TCP_SYN = 1,          ///< TCP半开扫描（SYN扫描，不建立完整连接）
    TCP_FIN = 2,          ///< TCP FIN扫描（发送FIN包探测）
    TCP_XMAS = 3,         ///< TCP圣诞树扫描（FIN+URG+PSH标志）
    TCP_NULL = 4,         ///< TCP空扫描（无标志位）
    UDP = 5,              ///< UDP扫描
    TCP_ACK = 6,          ///< TCP ACK扫描（用于防火墙规则探测）
    MAX_SCAN_TYPE         ///< 扫描类型最大值（用于边界检查）
};

// ============================================================================
//  端口状态枚举
// ============================================================================

/**
 * @enum PortStatus
 * @brief 端口状态枚举
 * @details 定义扫描过程中端口可能的状态
 */
enum class PortStatus : uint8_t {
    UNKNOWN = 0,          ///< 未知状态（初始值）
    OPEN = 1,             ///< 端口开放
    CLOSED = 2,           ///< 端口关闭
    FILTERED = 3,         ///< 端口被过滤（防火墙拦截）
    UNFILTERED = 4,       ///< 端口未过滤但状态不确定
    OPEN_FILTERED = 5     ///< 开放或过滤（UDP扫描常见）
};

// ============================================================================
//  任务状态枚举
// ============================================================================

/**
 * @enum TaskStatus
 * @brief 扫描任务状态枚举
 * @details 定义扫描任务在生命周期中的不同状态
 */
enum class TaskStatus : uint8_t {
    PENDING = 0,          ///< 任务等待执行
    RUNNING = 1,          ///< 任务正在执行
    PAUSED = 2,           ///< 任务已暂停
    COMPLETED = 3,        ///< 任务已完成
    CANCELLED = 4,        ///< 任务已取消
    FAILED = 5            ///< 任务执行失败
};

// ============================================================================
//  权限等级枚举
// ============================================================================

/**
 * @enum PermissionLevel
 * @brief 权限等级枚举
 * @details 实现权限分级控制，不同等级对应不同的功能访问权限
 * 
 * 权限等级说明：
 * - GUEST: 只读访问，只能查看已完成的扫描结果
 * - USER: 基本用户，可以执行简单的端口扫描
 * - ADVANCED: 高级用户，可以执行高级扫描技术，配置扫描参数
 * - ADMIN: 管理员，可以执行所有操作，包括危险操作
 */
enum class PermissionLevel : uint8_t {
    GUEST = 0,            ///< 访客权限（只读）
    USER = 1,             ///< 普通用户权限
    ADVANCED = 2,         ///< 高级用户权限
    ADMIN = 3,            ///< 管理员权限
    MAX_PERMISSION        ///< 权限等级最大值
};

// ============================================================================
//  扫描结果结构体
// ============================================================================

/**
 * @struct ScanResult
 * @brief 单个端口扫描结果结构体
 * @details 存储单个端口的扫描信息
 */
struct ScanResult {
    uint16_t port;                    ///< 端口号
    PortStatus status;                 ///< 端口状态
    std::string service_name;          ///< 服务名称（如 "http", "ssh"）
    std::string service_version;       ///< 服务版本（如 "Apache/2.4.41"）
    std::string banner;                ///< 服务Banner信息
    std::string protocol;              ///< 协议类型（"tcp" 或 "udp"）
    std::chrono::milliseconds scan_time; ///< 扫描耗时
    bool service_identified;           ///< 是否已识别服务
    
    ScanResult() 
        : port(0)
        , status(PortStatus::UNKNOWN)
        , protocol("tcp")
        , scan_time(0)
        , service_identified(false)
    {}
};

// ============================================================================
//  主机扫描结果结构体
// ============================================================================

/**
 * @struct HostResult
 * @brief 主机扫描结果结构体
 * @details 存储单个主机的完整扫描结果
 */
struct HostResult {
    std::string ip_address;            ///< IP地址
    std::string hostname;              ///< 主机名（如果可解析）
    bool is_alive;                     ///< 主机是否存活
    std::vector<ScanResult> ports;     ///< 端口扫描结果列表
    std::chrono::system_clock::time_point scan_start_time; ///< 扫描开始时间
    std::chrono::system_clock::time_point scan_end_time;   ///< 扫描结束时间
    std::string os_info;               ///< 操作系统信息（如果可识别）
    
    HostResult() 
        : is_alive(false)
    {}
};

// ============================================================================
//  扫描任务配置结构体
// ============================================================================

/**
 * @struct ScanConfig
 * @brief 扫描任务配置结构体
 * @details 包含所有扫描相关的配置参数
 */
struct ScanConfig {
    // 目标配置
    std::vector<std::string> targets;  ///< 目标IP/网段列表
    std::vector<uint16_t> ports;       ///< 要扫描的端口列表
    
    // 扫描技术配置
    ScanType scan_type;                 ///< 扫描类型
    int timeout_ms;                      ///< 超时时间（毫秒）
    int max_threads;                     ///< 最大线程数
    int max_retries;                     ///< 最大重试次数
    
    // 速率控制
    int scan_delay_ms;                   ///< 扫描间隔延迟（毫秒）
    int packets_per_second;              ///< 每秒发送包数（0表示不限制）
    
    // 功能开关
    bool detect_service;                 ///< 是否检测服务版本
    bool detect_os;                      ///< 是否检测操作系统
    bool resolve_hostname;               ///< 是否解析主机名
    bool skip_ping;                      ///< 是否跳过存活检测
    
    // 高级配置
    int fragment_size;                   ///< 分片大小（0表示不分片）
    uint8_t ttl;                         ///< TTL值
    uint16_t source_port;                ///< 源端口（0表示随机）
    
    ScanConfig() 
        : scan_type(ScanType::TCP_CONNECT)
        , timeout_ms(2000)
        , max_threads(50)
        , max_retries(2)
        , scan_delay_ms(0)
        , packets_per_second(0)
        , detect_service(true)
        , detect_os(false)
        , resolve_hostname(true)
        , skip_ping(false)
        , fragment_size(0)
        , ttl(64)
        , source_port(0)
    {}
};

// ============================================================================
//  服务指纹结构体
// ============================================================================

/**
 * @struct ServiceFingerprint
 * @brief 服务指纹结构体
 * @details 用于服务识别的指纹信息
 */
struct ServiceFingerprint {
    std::string service_name;           ///< 服务名称
    std::vector<std::string> probes;    ///< 探测数据包
    std::vector<std::string> patterns;  ///< 匹配模式（正则表达式）
    int priority;                        ///< 优先级（数字越小优先级越高）
    
    ServiceFingerprint() 
        : priority(100)
    {}
};

// ============================================================================
//  统计信息结构体
// ============================================================================

/**
 * @struct ScanStatistics
 * @brief 扫描统计信息结构体
 * @details 存储扫描过程中的统计数据
 */
struct ScanStatistics {
    // 目标统计
    size_t total_targets;               ///< 总目标数
    size_t alive_targets;                ///< 存活目标数
    
    // 端口统计
    size_t total_ports_scanned;          ///< 已扫描端口总数
    size_t open_ports;                   ///< 开放端口数
    size_t closed_ports;                 ///< 关闭端口数
    size_t filtered_ports;               ///< 被过滤端口数
    
    // 时间统计
    std::chrono::seconds elapsed_time;   ///< 已用时间
    double ports_per_second;             ///< 每秒扫描端口数
    
    // 服务统计
    size_t services_identified;          ///< 已识别服务数
    
    ScanStatistics() 
        : total_targets(0)
        , alive_targets(0)
        , total_ports_scanned(0)
        , open_ports(0)
        , closed_ports(0)
        , filtered_ports(0)
        , elapsed_time(0)
        , ports_per_second(0.0)
        , services_identified(0)
    {}
};

// ============================================================================
//  进度信息结构体
// ============================================================================

/**
 * @struct ProgressInfo
 * @brief 扫描进度信息结构体
 * @details 用于报告扫描进度
 */
struct ProgressInfo {
    size_t total_items;                  ///< 总项目数
    size_t completed_items;              ///< 已完成项目数
    double percentage;                   ///< 完成百分比
    size_t current_target;               ///< 当前正在扫描的目标索引
    uint16_t current_port;               ///< 当前正在扫描的端口
    
    ProgressInfo() 
        : total_items(0)
        , completed_items(0)
        , percentage(0.0)
        , current_target(0)
        , current_port(0)
    {}
};

// ============================================================================
//  工具函数
// ============================================================================

/**
 * @brief 将ScanType转换为字符串
 * @param type 扫描类型
 * @return 对应的字符串表示
 */
inline std::string scanTypeToString(ScanType type) {
    switch (type) {
        case ScanType::TCP_CONNECT: return "TCP Connect";
        case ScanType::TCP_SYN: return "TCP SYN";
        case ScanType::TCP_FIN: return "TCP FIN";
        case ScanType::TCP_XMAS: return "TCP XMAS";
        case ScanType::TCP_NULL: return "TCP NULL";
        case ScanType::UDP: return "UDP";
        case ScanType::TCP_ACK: return "TCP ACK";
        default: return "Unknown";
    }
}

/**
 * @brief 将PortStatus转换为字符串
 * @param status 端口状态
 * @return 对应的字符串表示
 */
inline std::string portStatusToString(PortStatus status) {
    switch (status) {
        case PortStatus::OPEN: return "open";
        case PortStatus::CLOSED: return "closed";
        case PortStatus::FILTERED: return "filtered";
        case PortStatus::UNFILTERED: return "unfiltered";
        case PortStatus::OPEN_FILTERED: return "open|filtered";
        default: return "unknown";
    }
}

/**
 * @brief 将TaskStatus转换为字符串
 * @param status 任务状态
 * @return 对应的字符串表示
 */
inline std::string taskStatusToString(TaskStatus status) {
    switch (status) {
        case TaskStatus::PENDING: return "pending";
        case TaskStatus::RUNNING: return "running";
        case TaskStatus::PAUSED: return "paused";
        case TaskStatus::COMPLETED: return "completed";
        case TaskStatus::CANCELLED: return "cancelled";
        case TaskStatus::FAILED: return "failed";
        default: return "unknown";
    }
}

/**
 * @brief 将PermissionLevel转换为字符串
 * @param level 权限等级
 * @return 对应的字符串表示
 */
inline std::string permissionLevelToString(PermissionLevel level) {
    switch (level) {
        case PermissionLevel::GUEST: return "Guest";
        case PermissionLevel::USER: return "User";
        case PermissionLevel::ADVANCED: return "Advanced";
        case PermissionLevel::ADMIN: return "Admin";
        default: return "Unknown";
    }
}

/**
 * @brief 检查权限是否足够
 * @param required 需要的权限等级
 * @param current 当前的权限等级
 * @return 如果当前权限等级 >= 需要的权限等级，返回true
 */
inline bool hasPermission(PermissionLevel required, PermissionLevel current) {
    return static_cast<uint8_t>(current) >= static_cast<uint8_t>(required);
}

} // namespace portscanner

#endif // PORTSCANNER_TYPES_H

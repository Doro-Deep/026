/**
 * @file result_exporter.h
 * @brief 结果导出模块头文件
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本模块负责将扫描结果导出为各种格式，包括：
 * 1. JSON格式（适合程序处理）
 * 2. XML格式（结构化数据）
 * 3. CSV格式（适合表格软件）
 * 4. TXT格式（纯文本报告）
 * 5. HTML格式（可视化报告）
 * 
 * 导出功能特点：
 * - 支持完整导出和增量导出
 * - 支持过滤导出（只导出开放端口、特定服务等）
 * - 支持多文件合并导出
 * - 支持压缩导出（可选）
 * 
 * @note
 * - 大结果集建议使用流式导出
 * - HTML报告包含统计信息和可视化
 */

#ifndef PORTSCANNER_RESULT_EXPORTER_H
#define PORTSCANNER_RESULT_EXPORTER_H

#include "types.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <algorithm>

namespace portscanner {

// ============================================================================
//  导出格式枚举
// ============================================================================

/**
 * @enum ExportFormat
 * @brief 导出格式枚举
 * @details 定义支持的导出格式
 */
enum class ExportFormat : uint8_t {
    JSON = 0,       ///< JSON格式
    XML = 1,        ///< XML格式
    CSV = 2,        ///< CSV格式
    TXT = 3,        ///< 纯文本格式
    HTML = 4,       ///< HTML格式
    NESSUS = 5,     ///< Nessus兼容格式
    MAX_FORMAT      ///< 格式最大值
};

// ============================================================================
//  导出过滤器结构体
// ============================================================================

/**
 * @struct ExportFilter
 * @brief 导出过滤器结构体
 * @details 用于过滤要导出的结果
 */
struct ExportFilter {
    bool only_open_ports;               ///< 只导出开放端口
    bool only_identified_services;      ///< 只导出已识别服务
    std::vector<uint16_t> include_ports; ///< 包含的端口列表
    std::vector<uint16_t> exclude_ports; ///< 排除的端口列表
    std::vector<std::string> include_services; ///< 包含的服务列表
    std::vector<std::string> exclude_services; ///< 排除的服务列表
    std::vector<std::string> include_targets;  ///< 包含的目标列表
    std::vector<std::string> exclude_targets;  ///< 排除的目标列表
    
    ExportFilter()
        : only_open_ports(false)
        , only_identified_services(false)
    {}
    
    /**
     * @brief 检查主机结果是否匹配过滤器
     * @param result 主机结果
     * @return true 匹配
     * @return false 不匹配
     */
    bool matches(const HostResult& result) const;
    
    /**
     * @brief 检查端口结果是否匹配过滤器
     * @param result 端口结果
     * @return true 匹配
     * @return false 不匹配
     */
    bool matches(const ScanResult& result) const;
};

// ============================================================================
//  导出配置结构体
// ============================================================================

/**
 * @struct ExportConfig
 * @brief 导出配置结构体
 * @details 定义导出的各种配置选项
 */
struct ExportConfig {
    ExportFormat format;                ///< 导出格式
    std::string output_path;            ///< 输出文件路径
    bool include_statistics;            ///< 是否包含统计信息
    bool include_timestamps;            ///< 是否包含时间戳
    bool pretty_print;                  ///< 是否美化输出（JSON/XML）
    bool compress_output;               ///< 是否压缩输出
    int compression_level;              ///< 压缩级别（1-9）
    ExportFilter filter;                ///< 过滤器
    std::string report_title;           ///< 报告标题
    std::string generated_by;           ///< 生成者信息
    
    ExportConfig()
        : format(ExportFormat::JSON)
        , include_statistics(true)
        , include_timestamps(true)
        , pretty_print(true)
        , compress_output(false)
        , compression_level(6)
        , report_title("Port Scanner Report")
        , generated_by("PortScanner Tool")
    {}
};

// ============================================================================
//  结果导出器类
// ============================================================================

/**
 * @class ResultExporter
 * @brief 结果导出器类
 * @details 负责将扫描结果导出为各种格式
 */
class ResultExporter {
public:
    // ========================================================================
    //  构造与析构
    // ========================================================================
    
    /**
     * @brief 构造函数
     */
    ResultExporter() = default;
    
    /**
     * @brief 析构函数
     */
    ~ResultExporter() = default;
    
    // ========================================================================
    //  主要导出方法
    // ========================================================================
    
    /**
     * @brief 导出单个主机结果
     * @param result 主机结果
     * @param config 导出配置
     * @return true 导出成功
     * @return false 导出失败
     */
    bool exportResult(const HostResult& result, 
                       const ExportConfig& config);
    
    /**
     * @brief 导出多个主机结果
     * @param results 主机结果列表
     * @param config 导出配置
     * @return true 导出成功
     * @return false 导出失败
     */
    bool exportResults(const std::vector<HostResult>& results,
                        const ExportConfig& config);
    
    /**
     * @brief 导出到字符串
     * @param results 主机结果列表
     * @param format 导出格式
     * @param pretty_print 是否美化输出
     * @return std::string 导出的字符串
     */
    std::string exportToString(const std::vector<HostResult>& results,
                                 ExportFormat format,
                                 bool pretty_print = true);
    
    // ========================================================================
    //  特定格式导出方法
    // ========================================================================
    
    /**
     * @brief 导出为JSON格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string JSON字符串
     */
    std::string exportToJSON(const std::vector<HostResult>& results,
                               const ExportConfig& config);
    
    /**
     * @brief 导出为XML格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string XML字符串
     */
    std::string exportToXML(const std::vector<HostResult>& results,
                              const ExportConfig& config);
    
    /**
     * @brief 导出为CSV格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string CSV字符串
     */
    std::string exportToCSV(const std::vector<HostResult>& results,
                              const ExportConfig& config);
    
    /**
     * @brief 导出为纯文本格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string 纯文本字符串
     */
    std::string exportToTXT(const std::vector<HostResult>& results,
                              const ExportConfig& config);
    
    /**
     * @brief 导出为HTML格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string HTML字符串
     */
    std::string exportToHTML(const std::vector<HostResult>& results,
                               const ExportConfig& config);
    
    /**
     * @brief 导出为Nessus兼容格式
     * @param results 主机结果列表
     * @param config 导出配置
     * @return std::string Nessus格式XML字符串
     */
    std::string exportToNessus(const std::vector<HostResult>& results,
                                 const ExportConfig& config);
    
    // ========================================================================
    //  统计信息生成
    // ========================================================================
    
    /**
     * @brief 生成扫描统计信息
     * @param results 主机结果列表
     * @return ScanStatistics 统计信息
     */
    ScanStatistics generateStatistics(const std::vector<HostResult>& results);

private:
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 转义JSON特殊字符
     * @param str 原始字符串
     * @return std::string 转义后的字符串
     */
    std::string escapeJSON(const std::string& str);
    
    /**
     * @brief 转义XML特殊字符
     * @param str 原始字符串
     * @return std::string 转义后的字符串
     */
    std::string escapeXML(const std::string& str);
    
    /**
     * @brief 转义CSV特殊字符
     * @param str 原始字符串
     * @return std::string 转义后的字符串
     */
    std::string escapeCSV(const std::string& str);
    
    /**
     * @brief 生成HTML样式
     * @return std::string CSS样式
     */
    std::string generateHTMLStyle();
    
    /**
     * @brief 生成HTML表格
     * @param results 主机结果列表
     * @return std::string HTML表格
     */
    std::string generateHTMLTable(const std::vector<HostResult>& results);
    
    /**
     * @brief 生成HTML统计信息
     * @param stats 统计信息
     * @return std::string HTML统计信息
     */
    std::string generateHTMLStats(const ScanStatistics& stats);
    
    /**
     * @brief 获取当前时间字符串
     * @return std::string 格式化的时间字符串
     */
    std::string getCurrentTimeString();
    
    /**
     * @brief 写入文件
     * @param path 文件路径
     * @param content 文件内容
     * @return true 写入成功
     * @return false 写入失败
     */
    bool writeFile(const std::string& path, const std::string& content);
    
    /**
     * @brief 过滤结果
     * @param results 原始结果列表
     * @param filter 过滤器
     * @return std::vector<HostResult> 过滤后的结果列表
     */
    std::vector<HostResult> filterResults(
        const std::vector<HostResult>& results,
        const ExportFilter& filter);
};

// ============================================================================
//  导出过滤器实现
// ============================================================================

inline bool ExportFilter::matches(const HostResult& result) const {
    // 检查目标过滤
    if (!include_targets.empty()) {
        bool included = false;
        for (const auto& target : include_targets) {
            if (result.ip_address == target) {
                included = true;
                break;
            }
        }
        if (!included) return false;
    }
    
    for (const auto& target : exclude_targets) {
        if (result.ip_address == target) {
            return false;
        }
    }
    
    return true;
}

inline bool ExportFilter::matches(const ScanResult& result) const {
    // 检查端口状态过滤
    if (only_open_ports && result.status != PortStatus::OPEN) {
        return false;
    }
    
    // 检查服务识别过滤
    if (only_identified_services && !result.service_identified) {
        return false;
    }
    
    // 检查端口过滤
    if (!include_ports.empty()) {
        bool included = false;
        for (uint16_t port : include_ports) {
            if (result.port == port) {
                included = true;
                break;
            }
        }
        if (!included) return false;
    }
    
    for (uint16_t port : exclude_ports) {
        if (result.port == port) {
            return false;
        }
    }
    
    // 检查服务过滤
    if (!include_services.empty()) {
        bool included = false;
        for (const auto& service : include_services) {
            if (result.service_name == service) {
                included = true;
                break;
            }
        }
        if (!included) return false;
    }
    
    for (const auto& service : exclude_services) {
        if (result.service_name == service) {
            return false;
        }
    }
    
    return true;
}

} // namespace portscanner

#endif // PORTSCANNER_RESULT_EXPORTER_H

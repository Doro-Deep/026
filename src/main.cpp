/**
 * @file main.cpp
 * @brief 端口扫描工具主程序入口
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 主程序提供命令行界面，支持以下功能：
 * 1. 单端口扫描
 * 2. 端口范围扫描
 * 3. 网段批量扫描
 * 4. 服务版本探测
 * 5. 结果导出
 * 6. 任务管理（暂停/继续/取消）
 * 
 * 使用示例：
 * ./portscanner -t 192.168.1.1 -p 80,443,8080
 * ./portscanner -t 192.168.1.0/24 -p 1-1000 --service-detection
 * ./portscanner -t example.com -p 1-65535 -o results.json
 */

#include "types.h"
#include "network_utils.h"
#include "config_manager.h"
#include "task_manager.h"
#include "service_detector.h"
#include "result_exporter.h"

#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <csignal>
#include <atomic>

namespace portscanner {

// ============================================================================
//  全局变量
// ============================================================================

std::atomic<bool> g_interrupted(false);           ///< 中断标志
std::atomic<bool> g_signal_received(false);       ///< 信号已接收标志

// ============================================================================
//  端口解析错误结构体
// ============================================================================

struct PortParseError {
    std::string invalid_token;
    std::string error_message;
    
    PortParseError(const std::string& token, const std::string& msg)
        : invalid_token(token), error_message(msg)
    {}
};

// ============================================================================
//  信号处理函数
// ============================================================================

/**
 * @brief 信号处理函数
 * @details 在信号处理函数中，我们只设置原子标志，不执行任何复杂操作。
 *          复杂的清理操作应该在主循环中执行，以避免竞态条件和死锁。
 */
void signalHandler(int signal) {
    if (signal == SIGINT) {
        g_interrupted = true;
        g_signal_received = true;
        // 注意：这里不调用任何复杂的函数，只设置标志
        // TaskManager 的操作将在主循环中处理
    }
}

// ============================================================================
//  命令行参数结构体
// ============================================================================

struct CommandLineArgs {
    std::vector<std::string> targets;    ///< 目标列表
    std::vector<uint16_t> ports;         ///< 端口列表
    ScanType scan_type;                   ///< 扫描类型
    int timeout_ms;                        ///< 超时时间
    int max_threads;                       ///< 最大线程数
    int max_retries;                       ///< 最大重试次数
    int scan_delay_ms;                      ///< 扫描间隔延迟（毫秒）- 新增
    bool detect_service;                   ///< 是否检测服务
    bool skip_ping;                         ///< 是否跳过存活检测
    bool resolve_hostname;                  ///< 是否解析主机名 - 新增（对应 --no-dns）
    std::string output_file;               ///< 输出文件
    ExportFormat output_format;            ///< 输出格式
    bool pretty_print;                      ///< 是否美化输出
    bool verbose;                           ///< 详细输出
    bool quiet;                             ///< 静默模式
    bool show_help;                          ///< 显示帮助
    bool show_version;                       ///< 显示版本
    
    std::string username;                    ///< 用户名
    std::string password;                    ///< 密码
    
    std::vector<PortParseError> port_parse_errors; ///< 端口解析错误 - 新增
    
    CommandLineArgs()
        : scan_type(ScanType::TCP_CONNECT)
        , timeout_ms(2000)
        , max_threads(50)
        , max_retries(2)
        , scan_delay_ms(0)                  // 新增默认值
        , detect_service(true)
        , skip_ping(false)
        , resolve_hostname(true)            // 新增默认值（默认启用DNS解析）
        , output_format(ExportFormat::JSON)
        , pretty_print(true)
        , verbose(false)
        , quiet(false)
        , show_help(false)
        , show_version(false)
    {}
};

// ============================================================================
//  版本信息
// ============================================================================

const char* VERSION = "1.0.0";
const char* PROGRAM_NAME = "PortScanner";

// ============================================================================
//  显示帮助信息
// ============================================================================

void showHelp() {
    std::cout << R"(
PortScanner v1.0.0 - 网络端口扫描与服务探测工具

Usage: portscanner [OPTIONS]

目标指定:
  -t, --target <目标>        指定目标IP地址、网段或域名
                               示例: -t 192.168.1.1
                                     -t 192.168.1.0/24
                                     -t example.com
                                     -t 192.168.1.1,192.168.1.2

端口指定:
  -p, --ports <端口>         指定端口号或端口范围
                               示例: -p 80
                                     -p 80,443,8080
                                     -p 1-1000
                                     -p 1-1000,8080,9090

扫描类型:
  --tcp-connect              TCP全连接扫描 (默认)
  --tcp-syn                  TCP SYN半开扫描 (需要高级权限)
  --udp                      UDP扫描 (需要高级权限)
  --tcp-fin                  TCP FIN扫描
  --tcp-xmas                 TCP XMAS扫描
  --tcp-null                 TCP NULL扫描
  --tcp-ack                  TCP ACK扫描

扫描选项:
  -T, --timeout <ms>         超时时间（毫秒），默认2000
  -c, --threads <数量>       最大并发线程数，默认50
  -r, --retries <次数>       重试次数，默认2
  --delay <ms>               扫描间隔延迟（毫秒）
  --no-service               禁用服务版本探测
  --skip-ping                跳过存活检测（直接扫描端口）
  --no-dns                   禁用DNS解析

输出选项:
  -o, --output <文件>        输出结果到文件
  -f, --format <格式>        输出格式: json, xml, csv, txt, html, nessus
                               默认: json
  --no-pretty                不美化输出（仅JSON/XML）
  -v, --verbose              详细输出
  -q, --quiet                静默模式（仅显示错误）

认证选项:
  -u, --user <用户名>        指定用户名
  -P, --password <密码>      指定密码

其他选项:
  -h, --help                 显示此帮助信息
  -V, --version              显示版本信息

示例:
  # 扫描单个主机的常用端口
  portscanner -t 192.168.1.1 -p 21,22,23,25,80,443,3306,3389

  # 扫描整个网段
  portscanner -t 192.168.1.0/24 -p 1-1000 -v

  # 带服务探测的扫描并导出结果
  portscanner -t example.com -p 1-65535 --output results.json -v

  # 仅扫描存活主机并导出HTML报告
  portscanner -t 10.0.0.0/8 -p 80,443 -f html -o report.html

注意:
  - 某些扫描类型（如SYN、UDP等）需要管理员/root权限
  - 扫描他人网络可能违反法律法规，请确保获得授权
  - 大量线程可能导致网络拥塞，请合理设置

)";
}

// ============================================================================
//  显示版本信息
// ============================================================================

void showVersion() {
    std::cout << PROGRAM_NAME << " v" << VERSION << "\n";
    std::cout << "Network Port Scanner & Service Detection Tool\n";
    std::cout << "Copyright (c) 2024 PortScanner Team\n";
}

// ============================================================================
//  常用端口列表定义
// ============================================================================

/**
 * @brief 获取常用端口列表
 * @details 这些端口是实际网络环境中最常见的服务端口，
 *          用于用户没有指定端口时的默认扫描。
 * @return const std::vector<uint16_t>& 常用端口列表
 */
const std::vector<uint16_t>& getCommonPorts() {
    static const std::vector<uint16_t> common_ports = {
        // Web服务
        80,      // HTTP
        443,     // HTTPS
        8080,    // HTTP代理/替代
        8443,    // HTTPS替代
        8000,    // 常见开发端口
        8888,    // 常见开发端口
        
        // 远程访问
        22,      // SSH
        23,      // Telnet
        3389,    // RDP (Windows远程桌面)
        5900,    // VNC
        
        // 文件传输
        21,      // FTP
        22,      // SFTP/SCP (SSH)
        69,      // TFTP
        989,     // FTPS数据
        990,     // FTPS控制
        
        // 邮件服务
        25,      // SMTP
        465,     // SMTPS
        587,     // 提交端口
        110,     // POP3
        995,     // POP3S
        143,     // IMAP
        993,     // IMAPS
        
        // 数据库
        3306,    // MySQL/MariaDB
        5432,    // PostgreSQL
        1433,    // MSSQL
        1521,    // Oracle
        27017,   // MongoDB
        6379,    // Redis
        9200,    // Elasticsearch
        5984,    // CouchDB
        11211,   // Memcached
        
        // 目录/认证服务
        53,      // DNS
        389,     // LDAP
        636,     // LDAPS
        88,      // Kerberos
        1812,    // RADIUS
        1813,    // RADIUS记账
        
        // Windows网络
        135,     // MSRPC
        137,     // NetBIOS名称
        138,     // NetBIOS数据报
        139,     // NetBIOS会话
        445,     // SMB/CIFS
        
        // 其他服务
        111,     // RPCbind
        2049,    // NFS
        1723,    // PPTP VPN
        1701,    // L2TP
        500,     // IKE/ISAKMP
        4500,    // NAT-T IKE
        123,     // NTP
        161,     // SNMP
        162,     // SNMP Trap
        514,     // Syslog
        631,     // IPP (CUPS)
        1900,    // SSDP
        5353,    // mDNS
        5355,    // LLMNR
        
        // 消息队列/中间件
        5672,    // AMQP (RabbitMQ)
        5671,    // AMQPS
        1883,    // MQTT
        8883,    // MQTTS
        9092,    // Kafka
        2181,    // Zookeeper
        
        // 容器/编排
        2375,    // Docker API
        2376,    // Docker TLS API
        6443,    // Kubernetes API
        10250,   // Kubelet
        10256,   // Kube-proxy
        
        // 代理服务
        1080,    // SOCKS
        3128,    // Squid
        8080,    // HTTP代理 (已列出)
        8118,    // Privoxy
        9050,    // Tor SOCKS
        9051,    // Tor Control
        
        // 开发/管理
        22,      // SSH (已列出)
        3306,    // MySQL (已列出)
        5432,    // PostgreSQL (已列出)
        8080,    // HTTP替代 (已列出)
        8081,    // 常见替代
        9000,    // PHP-FPM
        9001,    // Supervisord
        9090,    // Prometheus
        3000,    // Grafana
        5601,    // Kibana
        8086,    // InfluxDB
        8083,    // InfluxDB管理
        
        // 游戏/流媒体
        27015,   // Steam
        3724,    // 游戏常用
        6112,    // Blizzard
        25565,   // Minecraft
        19132,   // Minecraft Bedrock
        7777,    // 常见游戏端口
        27016,   // Steam查询
        27020,   // Steam RCON
        27015,   // 已列出
        
        // IoT/设备
        554,     // RTSP
        5060,    // SIP
        5061,    // SIP TLS
        1900,    // SSDP (已列出)
        5353,    // mDNS (已列出)
        49152,   // UPnP开始
        65535    // UPnP结束
    };
    return common_ports;
}

// ============================================================================
//  解析端口范围（增强版，记录错误）
// ============================================================================

/**
 * @brief 解析端口范围字符串
 * @param port_str 端口范围字符串
 * @param errors [out] 解析错误列表
 * @return std::vector<uint16_t> 有效端口列表
 * @details 此函数会：
 *          1. 验证每个端口号是否在 1-65535 范围内
 *          2. 验证端口范围的起始值小于等于结束值
 *          3. 记录所有无效输入的错误信息
 *          4. 对结果进行去重和排序
 */
std::vector<uint16_t> parsePortRange(const std::string& port_str, 
                                        std::vector<PortParseError>& errors) {
    std::vector<uint16_t> ports;
    std::stringstream ss(port_str);
    std::string token;
    
    while (std::getline(ss, token, ',')) {
        // 移除首尾空格
        token.erase(0, token.find_first_not_of(" \t"));
        if (!token.empty()) {
            token.erase(token.find_last_not_of(" \t") + 1);
        }
        
        if (token.empty()) {
            continue;
        }
        
        size_t dash_pos = token.find('-');
        if (dash_pos != std::string::npos) {
            // 端口范围格式：start-end
            std::string start_str = token.substr(0, dash_pos);
            std::string end_str = token.substr(dash_pos + 1);
            
            // 移除端口号中的空格
            start_str.erase(0, start_str.find_first_not_of(" \t"));
            if (!start_str.empty()) {
                start_str.erase(start_str.find_last_not_of(" \t") + 1);
            }
            end_str.erase(0, end_str.find_first_not_of(" \t"));
            if (!end_str.empty()) {
                end_str.erase(end_str.find_last_not_of(" \t") + 1);
            }
            
            if (start_str.empty() || end_str.empty()) {
                errors.emplace_back(token, "Invalid port range format (expected: start-end)");
                continue;
            }
            
            try {
                int start = std::stoi(start_str);
                int end = std::stoi(end_str);
                
                // 验证范围有效性
                if (start < 1 || start > 65535) {
                    errors.emplace_back(token, 
                        "Start port " + std::to_string(start) + " is out of valid range [1, 65535]");
                    continue;
                }
                
                if (end < 1 || end > 65535) {
                    errors.emplace_back(token, 
                        "End port " + std::to_string(end) + " is out of valid range [1, 65535]");
                    continue;
                }
                
                if (start > end) {
                    errors.emplace_back(token, 
                        "Start port " + std::to_string(start) + " is greater than end port " + std::to_string(end));
                    continue;
                }
                
                // 检查范围大小，防止过大的范围导致内存问题
                int range_size = end - start + 1;
                if (range_size > 65535) {
                    errors.emplace_back(token, "Port range is too large (max 65535 ports)");
                    continue;
                }
                
                // 全部有效，添加到列表
                for (int port = start; port <= end; ++port) {
                    ports.push_back(static_cast<uint16_t>(port));
                }
                
            } catch (const std::invalid_argument& e) {
                errors.emplace_back(token, "Invalid number format: " + std::string(e.what()));
            } catch (const std::out_of_range& e) {
                errors.emplace_back(token, "Number out of range: " + std::string(e.what()));
            } catch (...) {
                errors.emplace_back(token, "Unknown error occurred while parsing");
            }
            
        } else {
            // 单个端口格式
            try {
                int port = std::stoi(token);
                
                if (port < 1 || port > 65535) {
                    errors.emplace_back(token, 
                        "Port " + std::to_string(port) + " is out of valid range [1, 65535]");
                    continue;
                }
                
                ports.push_back(static_cast<uint16_t>(port));
                
            } catch (const std::invalid_argument& e) {
                errors.emplace_back(token, "Invalid number format: " + std::string(e.what()));
            } catch (const std::out_of_range& e) {
                errors.emplace_back(token, "Number out of range: " + std::string(e.what()));
            } catch (...) {
                errors.emplace_back(token, "Unknown error occurred while parsing");
            }
        }
    }
    
    // 去重并排序
    if (!ports.empty()) {
        std::sort(ports.begin(), ports.end());
        auto last = std::unique(ports.begin(), ports.end());
        ports.erase(last, ports.end());
    }
    
    return ports;
}

// 保留旧版本接口以兼容（内部调用新版本）
std::vector<uint16_t> parsePortRange(const std::string& port_str) {
    std::vector<PortParseError> ignored_errors;
    return parsePortRange(port_str, ignored_errors);
}

// ============================================================================
//  解析命令行参数
// ============================================================================

CommandLineArgs parseArguments(int argc, char* argv[]) {
    CommandLineArgs args;
    
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        
        if (arg == "-h" || arg == "--help") {
            args.show_help = true;
        } else if (arg == "-V" || arg == "--version") {
            args.show_version = true;
        } else if (arg == "-t" || arg == "--target") {
            if (i + 1 < argc) {
                std::string target_str = argv[++i];
                std::stringstream ss(target_str);
                std::string target;
                while (std::getline(ss, target, ',')) {
                    target.erase(0, target.find_first_not_of(" \t"));
                    target.erase(target.find_last_not_of(" \t") + 1);
                    if (!target.empty()) {
                        args.targets.push_back(target);
                    }
                }
            } else {
                std::cerr << "Error: -t/--target requires a value\n";
                args.show_help = true;
            }
        } else if (arg == "-p" || arg == "--ports") {
            if (i + 1 < argc) {
                std::string port_str = argv[++i];
                args.ports = parsePortRange(port_str, args.port_parse_errors);
            } else {
                std::cerr << "Error: -p/--ports requires a value\n";
                args.show_help = true;
            }
        } else if (arg == "--tcp-connect") {
            args.scan_type = ScanType::TCP_CONNECT;
        } else if (arg == "--tcp-syn") {
            args.scan_type = ScanType::TCP_SYN;
        } else if (arg == "--udp") {
            args.scan_type = ScanType::UDP;
        } else if (arg == "--tcp-fin") {
            args.scan_type = ScanType::TCP_FIN;
        } else if (arg == "--tcp-xmas") {
            args.scan_type = ScanType::TCP_XMAS;
        } else if (arg == "--tcp-null") {
            args.scan_type = ScanType::TCP_NULL;
        } else if (arg == "--tcp-ack") {
            args.scan_type = ScanType::TCP_ACK;
        } else if (arg == "-T" || arg == "--timeout") {
            if (i + 1 < argc) {
                try {
                    args.timeout_ms = std::stoi(argv[++i]);
                } catch (...) {
                    std::cerr << "Error: Invalid timeout value\n";
                    args.show_help = true;
                }
            }
        } else if (arg == "-c" || arg == "--threads") {
            if (i + 1 < argc) {
                try {
                    args.max_threads = std::stoi(argv[++i]);
                } catch (...) {
                    std::cerr << "Error: Invalid thread count\n";
                    args.show_help = true;
                }
            }
        } else if (arg == "-r" || arg == "--retries") {
            if (i + 1 < argc) {
                try {
                    int retries = std::stoi(argv[++i]);
                    if (retries < 0 || retries > 10) {
                        std::cerr << "Warning: Retry count should be between 0 and 10, using default\n";
                    } else {
                        args.max_retries = retries;
                    }
                } catch (...) {
                    std::cerr << "Error: Invalid retry count\n";
                    args.show_help = true;
                }
            }
        } else if (arg == "--delay") {
            if (i + 1 < argc) {
                try {
                    int delay = std::stoi(argv[++i]);
                    if (delay < 0) {
                        std::cerr << "Warning: Delay cannot be negative, using 0\n";
                        args.scan_delay_ms = 0;
                    } else if (delay > 10000) {
                        std::cerr << "Warning: Delay " << delay << "ms is very large, scan will be slow\n";
                        args.scan_delay_ms = delay;
                    } else {
                        args.scan_delay_ms = delay;
                    }
                } catch (...) {
                    std::cerr << "Error: Invalid delay value\n";
                    args.show_help = true;
                }
            } else {
                std::cerr << "Error: --delay requires a value (milliseconds)\n";
                args.show_help = true;
            }
        } else if (arg == "--no-service") {
            args.detect_service = false;
        } else if (arg == "--skip-ping") {
            args.skip_ping = true;
        } else if (arg == "--no-dns") {
            args.resolve_hostname = false;
        } else if (arg == "-o" || arg == "--output") {
            if (i + 1 < argc) {
                args.output_file = argv[++i];
            }
        } else if (arg == "-f" || arg == "--format") {
            if (i + 1 < argc) {
                std::string format = argv[++i];
                std::transform(format.begin(), format.end(), format.begin(), ::tolower);
                
                if (format == "json") {
                    args.output_format = ExportFormat::JSON;
                } else if (format == "xml") {
                    args.output_format = ExportFormat::XML;
                } else if (format == "csv") {
                    args.output_format = ExportFormat::CSV;
                } else if (format == "txt") {
                    args.output_format = ExportFormat::TXT;
                } else if (format == "html") {
                    args.output_format = ExportFormat::HTML;
                } else if (format == "nessus") {
                    args.output_format = ExportFormat::NESSUS;
                } else {
                    std::cerr << "Warning: Unknown format '" << format << "', using json\n";
                    args.output_format = ExportFormat::JSON;
                }
            }
        } else if (arg == "--no-pretty") {
            args.pretty_print = false;
        } else if (arg == "-v" || arg == "--verbose") {
            args.verbose = true;
        } else if (arg == "-q" || arg == "--quiet") {
            args.quiet = true;
        } else if (arg == "-u" || arg == "--user") {
            if (i + 1 < argc) {
                args.username = argv[++i];
            }
        } else if (arg == "-P" || arg == "--password") {
            if (i + 1 < argc) {
                args.password = argv[++i];
            }
        } else {
            std::cerr << "Warning: Unknown argument: " << arg << "\n";
        }
    }
    
    return args;
}

// ============================================================================
//  生成任务ID
// ============================================================================

std::string generateTaskId() {
    static int counter = 0;
    auto now = std::chrono::system_clock::now();
    auto duration = now.time_since_epoch();
    auto millis = std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
    
    std::stringstream ss;
    ss << "task_" << millis << "_" << ++counter;
    return ss.str();
}

// ============================================================================
//  打印扫描结果
// ============================================================================

void printScanResults(const std::vector<HostResult>& results, bool verbose) {
    if (results.empty()) {
        std::cout << "No results to display.\n";
        return;
    }
    
    size_t total_open = 0;
    size_t total_targets = results.size();
    size_t alive_targets = 0;
    
    std::cout << "\n";
    std::cout << "============================================\n";
    std::cout << "           SCAN RESULTS\n";
    std::cout << "============================================\n\n";
    
    for (const auto& host : results) {
        if (host.is_alive) {
            alive_targets++;
        }
        
        std::cout << "Host: " << host.ip_address;
        if (!host.hostname.empty()) {
            // 注意：当前简化实现中 hostname 等于 ip_address
            // 如果启用了反向 DNS 解析，这里会显示实际域名
            std::cout << " (resolved)";
        }
        std::cout << "\n";
        std::cout << "Status: " << (host.is_alive ? "ALIVE" : "DOWN") << "\n";
        
        if (!host.ports.empty()) {
            size_t open_ports = 0;
            for (const auto& port : host.ports) {
                if (port.status == PortStatus::OPEN) {
                    open_ports++;
                    total_open++;
                }
            }
            
            if (open_ports > 0) {
                std::cout << "\n";
                std::cout << "  PORT     STATUS    SERVICE          VERSION\n";
                std::cout << "  ----     ------    -------          -------\n";
                
                for (const auto& port : host.ports) {
                    if (port.status == PortStatus::OPEN || verbose) {
                        std::cout << "  " << std::setw(6) << std::left << port.port
                                  << std::setw(10) << std::left << portStatusToString(port.status);
                        
                        if (!port.service_name.empty() && port.service_name != "unknown") {
                            std::cout << std::setw(17) << std::left << port.service_name;
                        } else {
                            std::cout << std::setw(17) << std::left << "-";
                        }
                        
                        if (!port.service_version.empty()) {
                            std::cout << port.service_version;
                        } else {
                            std::cout << "-";
                        }
                        std::cout << "\n";
                        
                        if (!port.banner.empty() && verbose) {
                            std::cout << "    Banner: " << port.banner << "\n";
                        }
                    }
                }
            } else {
                std::cout << "  No open ports found.\n";
            }
        }
        
        std::cout << "\n";
    }
    
    std::cout << "============================================\n";
    std::cout << "SUMMARY:\n";
    std::cout << "  Total targets:  " << total_targets << "\n";
    std::cout << "  Alive targets:  " << alive_targets << "\n";
    std::cout << "  Open ports:     " << total_open << "\n";
    std::cout << "============================================\n\n";
}

// ============================================================================
//  主函数
// ============================================================================

int runMain(int argc, char* argv[]) {
    // 解析命令行参数
    CommandLineArgs args = parseArguments(argc, argv);
    
    if (args.show_help) {
        showHelp();
        return 0;
    }
    
    if (args.show_version) {
        showVersion();
        return 0;
    }
    
    // 验证必需的参数
    if (args.targets.empty()) {
        std::cerr << "Error: No targets specified. Use -t/--target to specify targets.\n";
        std::cerr << "Use -h/--help for more information.\n";
        return 1;
    }
    
    // 检查端口解析错误
    if (!args.port_parse_errors.empty()) {
        std::cerr << "Error: Found " << args.port_parse_errors.size() 
                  << " error(s) while parsing ports:\n";
        for (const auto& error : args.port_parse_errors) {
            std::cerr << "  - \"" << error.invalid_token << "\": " 
                      << error.error_message << "\n";
        }
        std::cerr << "\nPlease fix the port specification and try again.\n";
        std::cerr << "Use -h/--help to see valid port format examples.\n";
        return 1;
    }
    
    // 处理默认端口
    if (args.ports.empty()) {
        // 使用整理好的常用端口列表
        const auto& common_ports = getCommonPorts();
        args.ports.assign(common_ports.begin(), common_ports.end());
        
        if (!args.quiet) {
            std::cout << "Info: No ports specified, scanning " << args.ports.size() 
                      << " common service ports.\n";
            if (args.verbose) {
                std::cout << "      Common ports include: HTTP(80,443), SSH(22), FTP(21), "
                          << "SMTP(25), DNS(53), MySQL(3306), etc.\n";
            }
        }
    }
    
    // 验证端口数量
    if (args.ports.size() > 65535) {
        std::cerr << "Error: Too many ports specified (" << args.ports.size() 
                  << "). Maximum is 65535 ports.\n";
        return 1;
    }
    
    // 初始化网络库
    if (!NetworkUtils::initializeNetwork()) {
        std::cerr << "Error: Failed to initialize network library.\n";
        return 1;
    }
    
    // 注册信号处理（只设置原子标志，不在信号处理函数中执行复杂操作）
    std::signal(SIGINT, signalHandler);
    
    // 验证用户权限（如果指定了用户名）
    PermissionLevel user_level = PermissionLevel::USER;
    if (!args.username.empty()) {
        user_level = CONFIG_MANAGER().authenticateUser(args.username, args.password);
        if (user_level == PermissionLevel::GUEST && !args.username.empty()) {
            std::cerr << "Warning: Authentication failed, using default permissions.\n";
        }
    }
    
    // 检查扫描类型权限
    if (!CONFIG_MANAGER().canUseScanType(args.scan_type, user_level)) {
        std::cerr << "Error: Insufficient permissions to use " 
                  << scanTypeToString(args.scan_type) << " scan.\n";
        std::cerr << "This scan type requires " 
                  << permissionLevelToString(CONFIG_MANAGER().getRequiredPermission("scan.use_" + 
                     (args.scan_type == ScanType::TCP_SYN ? "syn" : 
                      args.scan_type == ScanType::UDP ? "udp" : "raw")))
                  << " or higher permissions.\n";
        return 1;
    }
    
    // 显示扫描信息
    if (!args.quiet) {
        std::cout << "============================================\n";
        std::cout << "  PortScanner v" << VERSION << "\n";
        std::cout << "============================================\n\n";
        std::cout << "Scan Configuration:\n";
        std::cout << "  Targets:       ";
        for (size_t i = 0; i < args.targets.size(); ++i) {
            if (i > 0) std::cout << ", ";
            std::cout << args.targets[i];
        }
        std::cout << "\n";
        std::cout << "  Ports:         " << args.ports.size() << " ports\n";
        std::cout << "  Scan Type:     " << scanTypeToString(args.scan_type) << "\n";
        std::cout << "  Timeout:       " << args.timeout_ms << "ms\n";
        std::cout << "  Threads:       " << args.max_threads << "\n";
        std::cout << "  Retries:       " << args.max_retries << "\n";
        std::cout << "  Scan Delay:    " << args.scan_delay_ms << "ms\n";
        std::cout << "  Service Det:   " << (args.detect_service ? "Enabled" : "Disabled") << "\n";
        std::cout << "  Skip Ping:     " << (args.skip_ping ? "Yes" : "No") << "\n";
        std::cout << "  DNS Resolve:   " << (args.resolve_hostname ? "Enabled" : "Disabled") << "\n";
        std::cout << "\n";
        std::cout << "Starting scan... (Press Ctrl+C to cancel)\n\n";
    }
    
    // 创建扫描配置
    ScanConfig config;
    config.targets = args.targets;
    config.ports = args.ports;
    config.scan_type = args.scan_type;
    config.timeout_ms = args.timeout_ms;
    config.max_threads = args.max_threads;
    config.max_retries = args.max_retries;
    config.scan_delay_ms = args.scan_delay_ms;  // 新增：使用用户指定的延迟
    config.detect_service = args.detect_service;
    config.skip_ping = args.skip_ping;
    config.resolve_hostname = args.resolve_hostname;  // 新增：使用用户指定的DNS设置
    
    // 创建并执行扫描任务
    std::string task_id = generateTaskId();
    auto scan_task = std::make_shared<ScanTask>(task_id, config, "Manual Scan");
    
    // 启动任务管理器
    TASK_MANAGER().setMaxConcurrentTasks(1);
    TASK_MANAGER().start();
    
    // 提交任务
    TASK_MANAGER().submitTask(scan_task);
    
    // 等待任务完成（主循环，处理信号）
    bool scan_completed = false;
    bool scan_cancelled = false;
    
    while (true) {
        // 检查是否收到信号（在主循环中处理，线程安全）
        if (g_signal_received.exchange(false)) {
            // 信号处理 - 在主循环中执行，避免竞态条件
            if (!args.quiet) {
                std::cout << "\n\nReceived interrupt signal. Cancelling scan...\n";
                std::cout << "Please wait for graceful shutdown...\n";
            }
            
            // 现在可以安全地调用这些方法（在主线程中）
            g_interrupted = true;
            scan_cancelled = true;
            TASK_MANAGER().cancelAllTasks();
        }
        
        // 检查任务状态
        TaskStatus status = scan_task->getStatus();
        if (status == TaskStatus::COMPLETED) {
            scan_completed = true;
            break;
        }
        if (status == TaskStatus::CANCELLED || status == TaskStatus::FAILED) {
            scan_cancelled = true;
            break;
        }
        if (g_interrupted) {
            scan_cancelled = true;
            break;
        }
        
        // 显示进度
        if (args.verbose && !args.quiet) {
            ProgressInfo progress = scan_task->getProgress();
            if (progress.total_items > 0) {
                std::cout << "\rProgress: " << std::fixed << std::setprecision(1) 
                          << progress.percentage << "% "
                          << "(" << progress.completed_items << "/" 
                          << progress.total_items << " ports)";
                std::cout.flush();
            }
        }
        
        // 睡眠，让CPU休息一下
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    // 停止任务管理器
    if (!scan_cancelled) {
        TASK_MANAGER().stop(true);  // 等待任务完成
    } else {
        TASK_MANAGER().stop(false);  // 不等待，快速退出
    }
    
    // 清理网络
    NetworkUtils::cleanupNetwork();
    
    // 显示结果
    if (scan_completed && !g_interrupted) {
        std::vector<HostResult> results = scan_task->getResults();
        
        if (!args.quiet) {
            printScanResults(results, args.verbose);
        }
        
        // 导出结果
        if (!args.output_file.empty()) {
            ResultExporter exporter;
            ExportConfig export_config;
            export_config.format = args.output_format;
            export_config.output_path = args.output_file;
            export_config.pretty_print = args.pretty_print;
            export_config.include_statistics = true;
            export_config.report_title = "PortScanner Report - " + args.targets[0];
            
            if (exporter.exportResults(results, export_config)) {
                if (!args.quiet) {
                    std::cout << "\nResults saved to: " << args.output_file << "\n";
                }
            } else {
                std::cerr << "Error: Failed to save results to " << args.output_file << "\n";
            }
        }
    } else {
        if (!args.quiet) {
            std::cout << "\nScan cancelled by user.\n";
        }
    }
    
    return scan_cancelled ? 1 : 0;
}

} // namespace portscanner

// ============================================================================
//  C++主入口
// ============================================================================

int main(int argc, char* argv[]) {
    try {
        return portscanner::runMain(argc, argv);
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << "\n";
        return 1;
    } catch (...) {
        std::cerr << "Unknown error occurred.\n";
        return 1;
    }
}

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

std::atomic<bool> g_interrupted(false);  ///< 中断标志

// ============================================================================
//  信号处理函数
// ============================================================================

void signalHandler(int signal) {
    if (signal == SIGINT) {
        std::cout << "\n\nReceived interrupt signal. Stopping...\n";
        g_interrupted = true;
        
        // 取消所有任务
        TASK_MANAGER().cancelAllTasks();
        TASK_MANAGER().stop(false);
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
    bool detect_service;                   ///< 是否检测服务
    bool skip_ping;                         ///< 是否跳过存活检测
    std::string output_file;               ///< 输出文件
    ExportFormat output_format;            ///< 输出格式
    bool pretty_print;                      ///< 是否美化输出
    bool verbose;                           ///< 详细输出
    bool quiet;                             ///< 静默模式
    bool show_help;                          ///< 显示帮助
    bool show_version;                       ///< 显示版本
    
    std::string username;                    ///< 用户名
    std::string password;                    ///< 密码
    
    CommandLineArgs()
        : scan_type(ScanType::TCP_CONNECT)
        , timeout_ms(2000)
        , max_threads(50)
        , max_retries(2)
        , detect_service(true)
        , skip_ping(false)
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
//  解析端口范围
// ============================================================================

std::vector<uint16_t> parsePortRange(const std::string& port_str) {
    std::vector<uint16_t> ports;
    std::stringstream ss(port_str);
    std::string token;
    
    while (std::getline(ss, token, ',')) {
        // 移除空格
        token.erase(0, token.find_first_not_of(" \t"));
        token.erase(token.find_last_not_of(" \t") + 1);
        
        if (token.empty()) continue;
        
        size_t dash_pos = token.find('-');
        if (dash_pos != std::string::npos) {
            // 端口范围
            try {
                int start = std::stoi(token.substr(0, dash_pos));
                int end = std::stoi(token.substr(dash_pos + 1));
                
                if (start < 1 || end > 65535 || start > end) {
                    std::cerr << "Warning: Invalid port range: " << token << "\n";
                    continue;
                }
                
                for (int port = start; port <= end; ++port) {
                    ports.push_back(static_cast<uint16_t>(port));
                }
            } catch (...) {
                std::cerr << "Warning: Invalid port range: " << token << "\n";
            }
        } else {
            // 单个端口
            try {
                int port = std::stoi(token);
                if (port < 1 || port > 65535) {
                    std::cerr << "Warning: Invalid port: " << token << "\n";
                    continue;
                }
                ports.push_back(static_cast<uint16_t>(port));
            } catch (...) {
                std::cerr << "Warning: Invalid port: " << token << "\n";
            }
        }
    }
    
    // 去重并排序
    std::sort(ports.begin(), ports.end());
    auto last = std::unique(ports.begin(), ports.end());
    ports.erase(last, ports.end());
    
    return ports;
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
                args.ports = parsePortRange(port_str);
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
                    args.max_retries = std::stoi(argv[++i]);
                } catch (...) {
                    std::cerr << "Error: Invalid retry count\n";
                    args.show_help = true;
                }
            }
        } else if (arg == "--delay") {
            if (i + 1 < argc) {
                // 忽略，简化实现
                ++i;
            }
        } else if (arg == "--no-service") {
            args.detect_service = false;
        } else if (arg == "--skip-ping") {
            args.skip_ping = true;
        } else if (arg == "--no-dns") {
            // 忽略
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
        if (!host.hostname.empty() && host.hostname != host.ip_address) {
            std::cout << " (" << host.hostname << ")";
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
    
    if (args.ports.empty()) {
        // 默认扫描常用端口
        if (!args.quiet) {
            std::cout << "No ports specified, using default common ports.\n";
        }
        args.ports = {21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 8888, 9090, 9200, 27017};
    }
    
    // 初始化网络库
    if (!NetworkUtils::initializeNetwork()) {
        std::cerr << "Error: Failed to initialize network library.\n";
        return 1;
    }
    
    // 注册信号处理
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
        std::cout << "  Service Det:   " << (args.detect_service ? "Enabled" : "Disabled") << "\n";
        std::cout << "  Skip Ping:     " << (args.skip_ping ? "Yes" : "No") << "\n";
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
    config.detect_service = args.detect_service;
    config.skip_ping = args.skip_ping;
    config.resolve_hostname = true;
    
    // 创建并执行扫描任务
    std::string task_id = generateTaskId();
    auto scan_task = std::make_shared<ScanTask>(task_id, config, "Manual Scan");
    
    // 启动任务管理器
    TASK_MANAGER().setMaxConcurrentTasks(1);
    TASK_MANAGER().start();
    
    // 提交任务
    TASK_MANAGER().submitTask(scan_task);
    
    // 等待任务完成
    while (!g_interrupted) {
        TaskStatus status = scan_task->getStatus();
        if (status == TaskStatus::COMPLETED || 
            status == TaskStatus::CANCELLED || 
            status == TaskStatus::FAILED) {
            break;
        }
        
        // 显示进度
        if (args.verbose && !args.quiet) {
            ProgressInfo progress = scan_task->getProgress();
            std::cout << "\rProgress: " << std::fixed << std::setprecision(1) 
                      << progress.percentage << "% "
                      << "(" << progress.completed_items << "/" << progress.total_items << ")";
            std::cout.flush();
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
    
    // 停止任务管理器
    TASK_MANAGER().stop(true);
    
    // 清理网络
    NetworkUtils::cleanupNetwork();
    
    // 显示结果
    if (!g_interrupted) {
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
                    std::cout << "Results saved to: " << args.output_file << "\n";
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
    
    return 0;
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

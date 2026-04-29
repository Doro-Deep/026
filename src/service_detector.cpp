/**
 * @file service_detector.cpp
 * @brief 服务探测模块实现
 * @author PortScanner Team
 * @date 2024
 */

#include "service_detector.h"
#include <regex>

namespace portscanner {

// ============================================================================
//  服务探测器实现
// ============================================================================

ServiceDetector::ServiceDetector()
    : m_active_probing_enabled(true)
    , m_use_well_known_ports(true)
    , m_max_probe_attempts(3)
{
    initializeDefaultFingerprints();
}

void ServiceDetector::initializeDefaultFingerprints() {
    // HTTP服务指纹
    ServiceFingerprint http;
    http.service_name = "http";
    http.default_ports = {80, 8080, 8000, 8888, 9000};
    http.description = "Hypertext Transfer Protocol";
    
    ServiceProbe http_probe;
    http_probe.probe_name = "GETRequest";
    http_probe.payload = "GET / HTTP/1.0\r\n\r\n";
    http_probe.is_hex = false;
    http_probe.timeout_ms = 5000;
    http.probes.push_back(http_probe);
    
    ServiceMatchRule http_rule;
    http_rule.service_name = "http";
    http_rule.regex_pattern = "Server: ([^\\r\\n]+)";
    http_rule.version_group = "$1";
    http_rule.confidence = 90;
    http.match_rules.push_back(http_rule);
    
    m_fingerprints.push_back(http);
    
    // SSH服务指纹
    ServiceFingerprint ssh;
    ssh.service_name = "ssh";
    ssh.default_ports = {22};
    ssh.description = "Secure Shell Protocol";
    
    ServiceProbe ssh_probe;
    ssh_probe.probe_name = "SSHNull";
    ssh_probe.payload = "";  // SSH服务通常会主动发送Banner
    ssh_probe.is_hex = false;
    ssh_probe.timeout_ms = 5000;
    ssh.probes.push_back(ssh_probe);
    
    ServiceMatchRule ssh_rule;
    ssh_rule.service_name = "ssh";
    ssh_rule.regex_pattern = "SSH-([\\d.]+)-(.*)";
    ssh_rule.version_group = "$1 $2";
    ssh_rule.confidence = 95;
    ssh.match_rules.push_back(ssh_rule);
    
    m_fingerprints.push_back(ssh);
    
    // FTP服务指纹
    ServiceFingerprint ftp;
    ftp.service_name = "ftp";
    ftp.default_ports = {21, 2121};
    ftp.description = "File Transfer Protocol";
    
    ServiceProbe ftp_probe;
    ftp_probe.probe_name = "FTPNull";
    ftp_probe.payload = "";
    ftp_probe.is_hex = false;
    ftp_probe.timeout_ms = 5000;
    ftp.probes.push_back(ftp_probe);
    
    ServiceMatchRule ftp_rule;
    ftp_rule.service_name = "ftp";
    ftp_rule.regex_pattern = "220[ -]([^\\r\\n]+)";
    ftp_rule.version_group = "$1";
    ftp_rule.confidence = 85;
    ftp.match_rules.push_back(ftp_rule);
    
    m_fingerprints.push_back(ftp);
    
    // SMTP服务指纹
    ServiceFingerprint smtp;
    smtp.service_name = "smtp";
    smtp.default_ports = {25, 465, 587, 2525};
    smtp.description = "Simple Mail Transfer Protocol";
    
    ServiceProbe smtp_probe;
    smtp_probe.probe_name = "EHLO";
    smtp_probe.payload = "EHLO localhost\r\n";
    smtp_probe.is_hex = false;
    smtp_probe.timeout_ms = 5000;
    smtp.probes.push_back(smtp_probe);
    
    ServiceMatchRule smtp_rule;
    smtp_rule.service_name = "smtp";
    smtp_rule.regex_pattern = "220[ -]([^\\r\\n]+)";
    smtp_rule.version_group = "$1";
    smtp_rule.confidence = 85;
    smtp.match_rules.push_back(smtp_rule);
    
    m_fingerprints.push_back(smtp);
    
    // MySQL服务指纹
    ServiceFingerprint mysql;
    mysql.service_name = "mysql";
    mysql.default_ports = {3306, 3307};
    mysql.description = "MySQL Database";
    
    ServiceProbe mysql_probe;
    mysql_probe.probe_name = "MySQLNull";
    mysql_probe.payload = "";
    mysql_probe.is_hex = false;
    mysql_probe.timeout_ms = 5000;
    mysql.probes.push_back(mysql_probe);
    
    m_fingerprints.push_back(mysql);
    
    // Redis服务指纹
    ServiceFingerprint redis;
    redis.service_name = "redis";
    redis.default_ports = {6379};
    redis.description = "Redis Key-Value Store";
    
    ServiceProbe redis_probe;
    redis_probe.probe_name = "PING";
    redis_probe.payload = "PING\r\n";
    redis_probe.is_hex = false;
    redis_probe.timeout_ms = 5000;
    redis.probes.push_back(redis_probe);
    
    ServiceMatchRule redis_rule;
    redis_rule.service_name = "redis";
    redis_rule.regex_pattern = "\\+PONG";
    redis_rule.confidence = 90;
    redis.match_rules.push_back(redis_rule);
    
    m_fingerprints.push_back(redis);
    
    // MongoDB服务指纹
    ServiceFingerprint mongodb;
    mongodb.service_name = "mongodb";
    mongodb.default_ports = {27017, 27018, 27019};
    mongodb.description = "MongoDB Database";
    
    m_fingerprints.push_back(mongodb);
    
    // PostgreSQL服务指纹
    ServiceFingerprint postgresql;
    postgresql.service_name = "postgresql";
    postgresql.default_ports = {5432};
    postgresql.description = "PostgreSQL Database";
    
    m_fingerprints.push_back(postgresql);
    
    // POP3服务指纹
    ServiceFingerprint pop3;
    pop3.service_name = "pop3";
    pop3.default_ports = {110, 995};
    pop3.description = "Post Office Protocol v3";
    
    ServiceMatchRule pop3_rule;
    pop3_rule.service_name = "pop3";
    pop3_rule.regex_pattern = "\\+OK";
    pop3_rule.confidence = 80;
    pop3.match_rules.push_back(pop3_rule);
    
    m_fingerprints.push_back(pop3);
    
    // IMAP服务指纹
    ServiceFingerprint imap;
    imap.service_name = "imap";
    imap.default_ports = {143, 993};
    imap.description = "Internet Message Access Protocol";
    
    ServiceMatchRule imap_rule;
    imap_rule.service_name = "imap";
    imap_rule.regex_pattern = "\\* OK";
    imap_rule.confidence = 80;
    imap.match_rules.push_back(imap_rule);
    
    m_fingerprints.push_back(imap);
    
    // Telnet服务指纹
    ServiceFingerprint telnet;
    telnet.service_name = "telnet";
    telnet.default_ports = {23};
    telnet.description = "Telnet Protocol";
    
    m_fingerprints.push_back(telnet);
    
    // DNS服务指纹
    ServiceFingerprint dns;
    dns.service_name = "domain";
    dns.default_ports = {53};
    dns.description = "Domain Name System";
    
    m_fingerprints.push_back(dns);
    
    // HTTPS服务指纹
    ServiceFingerprint https;
    https.service_name = "https";
    https.default_ports = {443, 8443};
    https.description = "HTTP over TLS/SSL";
    https.uses_tls = true;
    
    m_fingerprints.push_back(https);
}

// ============================================================================
//  指纹数据库管理
// ============================================================================

bool ServiceDetector::loadFingerprints(const std::string& file_path) {
    return true;
}

bool ServiceDetector::loadFingerprintsFromString(const std::string& json_string) {
    return true;
}

void ServiceDetector::addFingerprint(const ServiceFingerprint& fingerprint) {
    m_fingerprints.push_back(fingerprint);
}

// ============================================================================
//  服务探测方法
// ============================================================================

ServiceDetectionResult ServiceDetector::detectService(const std::string& ip,
                                                        uint16_t port,
                                                        const std::string& protocol,
                                                        int timeout_ms) {
    ServiceDetectionResult result;
    
    // 1. 首先尝试根据知名端口识别服务
    if (m_use_well_known_ports) {
        std::string well_known_service = NetworkUtils::getWellKnownService(port, protocol);
        if (well_known_service != "unknown") {
            result.service_name = well_known_service;
            result.confidence = 50;  // 中等置信度
            result.detection_method = "well_known_port";
        }
    }
    
    // 2. 尝试抓取Banner
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty()) {
        result.banner = banner;
        
        // 3. 分析Banner进行服务识别
        // SSH识别
        if (banner.substr(0, 4) == "SSH-") {
            result.service_name = "ssh";
            result.detection_method = "banner_analysis";
            result.confidence = 95;
            
            // 尝试解析版本
            size_t hyphen_pos = banner.find('-', 4);
            if (hyphen_pos != std::string::npos) {
                result.service_version = banner.substr(4, hyphen_pos - 4);
                result.product = banner.substr(hyphen_pos + 1);
            }
        }
        // FTP识别
        else if (banner.substr(0, 4) == "220 ") {
            result.service_name = "ftp";
            result.detection_method = "banner_analysis";
            result.confidence = 85;
        }
        // SMTP识别
        else if (banner.substr(0, 4) == "220-") {
            result.service_name = "smtp";
            result.detection_method = "banner_analysis";
            result.confidence = 80;
        }
        // HTTP识别
        else if (banner.find("HTTP/") != std::string::npos) {
            result.service_name = "http";
            result.detection_method = "banner_analysis";
            result.confidence = 90;
            
            // 尝试解析Server头
            size_t server_pos = banner.find("Server: ");
            if (server_pos != std::string::npos) {
                size_t line_end = banner.find("\r\n", server_pos);
                if (line_end != std::string::npos) {
                    result.service_version = banner.substr(server_pos + 8, line_end - server_pos - 8);
                }
            }
        }
        // POP3识别
        else if (banner.substr(0, 3) == "+OK") {
            result.service_name = "pop3";
            result.detection_method = "banner_analysis";
            result.confidence = 80;
        }
        // IMAP识别
        else if (banner.substr(0, 5) == "* OK ") {
            result.service_name = "imap";
            result.detection_method = "banner_analysis";
            result.confidence = 80;
        }
    }
    
    // 4. 如果启用了主动探测，尝试发送探测包
    if (m_active_probing_enabled) {
        // 针对HTTP的特殊探测
        if (result.service_name == "http" || result.service_name == "https") {
            ServiceDetectionResult http_result = detectHTTPService(ip, port, timeout_ms);
            if (http_result.confidence > result.confidence) {
                result = http_result;
            }
        }
        // 针对Redis的特殊探测
        else if (result.service_name == "redis" || result.service_name.empty()) {
            ServiceDetectionResult redis_result = detectRedisService(ip, port, timeout_ms);
            if (redis_result.confidence > result.confidence) {
                result = redis_result;
            }
        }
    }
    
    return result;
}

std::string ServiceDetector::grabBanner(const std::string& ip,
                                           uint16_t port,
                                           int timeout_ms) {
    std::string banner;
    
    // 创建TCP socket
    SocketType sock = NetworkUtils::createTCPSocket(false);
    if (sock == INVALID_SOCKET_VALUE) {
        return banner;
    }
    
    SocketRAII sock_raii(sock);
    
    // 设置超时
    NetworkUtils::setSocketTimeout(sock, timeout_ms);
    
    // 尝试连接
    bool connected = NetworkUtils::connectWithTimeout(sock, ip, port, timeout_ms);
    if (!connected) {
        return banner;
    }
    
    // 尝试接收Banner
    char buffer[4096];
    ssize_t received = NetworkUtils::receiveWithTimeout(sock, buffer, sizeof(buffer) - 1, timeout_ms / 2);
    
    if (received > 0) {
        buffer[received] = '\0';
        banner = std::string(buffer);
        
        // 清理不可打印字符
        std::string clean_banner;
        for (char c : banner) {
            if (isprint(static_cast<unsigned char>(c)) || c == '\r' || c == '\n' || c == '\t') {
                clean_banner += c;
            }
        }
        banner = clean_banner;
    }
    
    return banner;
}

std::string ServiceDetector::getServiceByPort(uint16_t port, 
                                                 const std::string& protocol) {
    return NetworkUtils::getWellKnownService(port, protocol);
}

// ============================================================================
//  特定服务探测方法
// ============================================================================

ServiceDetectionResult ServiceDetector::detectHTTPService(const std::string& ip,
                                                             uint16_t port,
                                                             int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "http";
    result.detection_method = "http_probe";
    result.confidence = 50;
    
    // 创建socket
    SocketType sock = NetworkUtils::createTCPSocket(false);
    if (sock == INVALID_SOCKET_VALUE) {
        return result;
    }
    
    SocketRAII sock_raii(sock);
    
    // 连接
    bool connected = NetworkUtils::connectWithTimeout(sock, ip, port, timeout_ms);
    if (!connected) {
        return result;
    }
    
    // 发送HTTP请求
    std::string request = "GET / HTTP/1.0\r\n"
                          "User-Agent: PortScanner/1.0\r\n"
                          "Accept: */*\r\n"
                          "Connection: close\r\n"
                          "\r\n";
    
    ssize_t sent = NetworkUtils::sendData(sock, request.c_str(), request.length());
    if (sent <= 0) {
        return result;
    }
    
    // 接收响应
    char buffer[8192];
    ssize_t received = NetworkUtils::receiveWithTimeout(sock, buffer, sizeof(buffer) - 1, timeout_ms);
    
    if (received > 0) {
        buffer[received] = '\0';
        std::string response(buffer);
        result.banner = response;
        
        // 检查是否是HTTP响应
        if (response.substr(0, 5) == "HTTP/") {
            result.confidence = 90;
            
            // 提取Server头
            size_t server_pos = response.find("Server: ");
            if (server_pos != std::string::npos) {
                size_t line_end = response.find("\r\n", server_pos);
                if (line_end != std::string::npos) {
                    result.service_version = response.substr(server_pos + 8, line_end - server_pos - 8);
                    
                    // 尝试提取产品和版本
                    size_t slash_pos = result.service_version.find('/');
                    if (slash_pos != std::string::npos) {
                        result.product = result.service_version.substr(0, slash_pos);
                    }
                }
            }
            
            // 检查是否是HTTPS（虽然我们用的是明文，但响应可能包含信息）
            if (response.find("location: https://") != std::string::npos ||
                response.find("Location: https://") != std::string::npos) {
                result.service_name = "https";
                result.description = "HTTP redirect to HTTPS";
            }
        }
    }
    
    return result;
}

ServiceDetectionResult ServiceDetector::detectSSHService(const std::string& ip,
                                                           uint16_t port,
                                                           int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "ssh";
    result.detection_method = "ssh_banner";
    result.confidence = 50;
    
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty() && banner.substr(0, 4) == "SSH-") {
        result.banner = banner;
        result.confidence = 95;
        
        // 解析SSH版本字符串
        // 格式通常是: SSH-<proto_version>-<software_version>
        size_t first_hyphen = banner.find('-', 4);
        if (first_hyphen != std::string::npos) {
            result.service_version = banner.substr(4, first_hyphen - 4);
            
            size_t second_hyphen = banner.find('-', first_hyphen + 1);
            if (second_hyphen != std::string::npos) {
                result.product = banner.substr(second_hyphen + 1);
            } else {
                result.product = banner.substr(first_hyphen + 1);
            }
            
            // 清理可能的换行
            size_t newline_pos = result.product.find("\r");
            if (newline_pos != std::string::npos) {
                result.product = result.product.substr(0, newline_pos);
            }
            newline_pos = result.product.find("\n");
            if (newline_pos != std::string::npos) {
                result.product = result.product.substr(0, newline_pos);
            }
        }
    }
    
    return result;
}

ServiceDetectionResult ServiceDetector::detectFTPService(const std::string& ip,
                                                           uint16_t port,
                                                           int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "ftp";
    result.detection_method = "ftp_banner";
    result.confidence = 50;
    
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty() && banner.substr(0, 4) == "220 ") {
        result.banner = banner;
        result.confidence = 85;
        
        // 尝试提取服务器信息
        size_t space_pos = banner.find(' ', 4);
        if (space_pos != std::string::npos) {
            result.product = banner.substr(space_pos + 1);
            
            // 清理换行
            size_t newline_pos = result.product.find("\r");
            if (newline_pos != std::string::npos) {
                result.product = result.product.substr(0, newline_pos);
            }
            newline_pos = result.product.find("\n");
            if (newline_pos != std::string::npos) {
                result.product = result.product.substr(0, newline_pos);
            }
        }
    }
    
    return result;
}

ServiceDetectionResult ServiceDetector::detectSMTPService(const std::string& ip,
                                                            uint16_t port,
                                                            int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "smtp";
    result.detection_method = "smtp_banner";
    result.confidence = 50;
    
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty() && banner.substr(0, 4) == "220-") {
        result.banner = banner;
        result.confidence = 80;
        
        // 尝试提取服务器信息
        size_t space_pos = banner.find(' ', 4);
        if (space_pos != std::string::npos) {
            result.product = banner.substr(space_pos + 1);
            
            // 清理换行
            size_t newline_pos = result.product.find("\r");
            if (newline_pos != std::string::npos) {
                result.product = result.product.substr(0, newline_pos);
            }
        }
    }
    
    return result;
}

ServiceDetectionResult ServiceDetector::detectRedisService(const std::string& ip,
                                                             uint16_t port,
                                                             int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "redis";
    result.detection_method = "redis_ping";
    result.confidence = 50;
    
    // 创建socket
    SocketType sock = NetworkUtils::createTCPSocket(false);
    if (sock == INVALID_SOCKET_VALUE) {
        return result;
    }
    
    SocketRAII sock_raii(sock);
    
    // 连接
    bool connected = NetworkUtils::connectWithTimeout(sock, ip, port, timeout_ms);
    if (!connected) {
        return result;
    }
    
    // 发送PING命令
    std::string ping = "PING\r\n";
    ssize_t sent = NetworkUtils::sendData(sock, ping.c_str(), ping.length());
    if (sent <= 0) {
        return result;
    }
    
    // 接收响应
    char buffer[1024];
    ssize_t received = NetworkUtils::receiveWithTimeout(sock, buffer, sizeof(buffer) - 1, timeout_ms);
    
    if (received > 0) {
        buffer[received] = '\0';
        std::string response(buffer);
        result.banner = response;
        
        // Redis PONG响应通常是 "+PONG\r\n"
        if (response.find("+PONG") != std::string::npos) {
            result.confidence = 90;
            result.detection_method = "redis_ping_response";
        }
        // 如果有错误响应，也可能是Redis
        else if (response.substr(0, 1) == "-") {
            result.confidence = 70;
        }
    }
    
    return result;
}

// 其他特定服务探测方法的简化实现
ServiceDetectionResult ServiceDetector::detectMySQLService(const std::string& ip,
                                                             uint16_t port,
                                                             int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "mysql";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    return result;
}

ServiceDetectionResult ServiceDetector::detectMongoDBService(const std::string& ip,
                                                               uint16_t port,
                                                               int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "mongodb";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    return result;
}

ServiceDetectionResult ServiceDetector::detectDNSService(const std::string& ip,
                                                           uint16_t port,
                                                           int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "domain";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    return result;
}

ServiceDetectionResult ServiceDetector::detectTelnetService(const std::string& ip,
                                                              uint16_t port,
                                                              int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "telnet";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    return result;
}

ServiceDetectionResult ServiceDetector::detectPOP3Service(const std::string& ip,
                                                           uint16_t port,
                                                           int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "pop3";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty() && banner.substr(0, 3) == "+OK") {
        result.banner = banner;
        result.confidence = 80;
        result.detection_method = "pop3_banner";
    }
    
    return result;
}

ServiceDetectionResult ServiceDetector::detectIMAPService(const std::string& ip,
                                                           uint16_t port,
                                                           int timeout_ms) {
    ServiceDetectionResult result;
    result.service_name = "imap";
    result.detection_method = "well_known_port";
    result.confidence = 50;
    
    std::string banner = grabBanner(ip, port, timeout_ms);
    if (!banner.empty() && banner.substr(0, 5) == "* OK ") {
        result.banner = banner;
        result.confidence = 80;
        result.detection_method = "imap_banner";
    }
    
    return result;
}

// ============================================================================
//  私有辅助方法
// ============================================================================

std::string ServiceDetector::probeService(const std::string& ip,
                                            uint16_t port,
                                            const ServiceProbe& probe,
                                            int timeout_ms) {
    std::string response;
    
    // 创建socket
    SocketType sock = NetworkUtils::createTCPSocket(false);
    if (sock == INVALID_SOCKET_VALUE) {
        return response;
    }
    
    SocketRAII sock_raii(sock);
    
    // 连接
    bool connected = NetworkUtils::connectWithTimeout(sock, ip, port, timeout_ms);
    if (!connected) {
        return response;
    }
    
    // 发送探测包
    if (!probe.payload.empty()) {
        ssize_t sent = NetworkUtils::sendData(sock, probe.payload.c_str(), probe.payload.length());
        if (sent <= 0) {
            return response;
        }
    }
    
    // 接收响应
    char buffer[4096];
    ssize_t received = NetworkUtils::receiveWithTimeout(sock, buffer, sizeof(buffer) - 1, probe.timeout_ms);
    
    if (received > 0) {
        buffer[received] = '\0';
        response = std::string(buffer);
    }
    
    return response;
}

bool ServiceDetector::matchResponse(const std::string& response,
                                      const ServiceFingerprint& fingerprint,
                                      ServiceDetectionResult& result) {
    for (const auto& rule : fingerprint.match_rules) {
        try {
            std::regex pattern(rule.regex_pattern);
            std::smatch matches;
            
            if (std::regex_search(response, matches, pattern)) {
                result.service_name = rule.service_name;
                result.confidence = rule.confidence;
                
                // 尝试提取版本号
                if (!rule.version_group.empty() && matches.size() > 1) {
                    result.service_version = matches[1].str();
                }
                
                return true;
            }
        } catch (...) {
            // 忽略正则表达式错误
        }
    }
    
    return false;
}

std::string ServiceDetector::parseVersion(const std::string& banner,
                                             const std::string& service_name) {
    // 简化实现 - 实际项目中可以使用正则表达式
    return "";
}

} // namespace portscanner

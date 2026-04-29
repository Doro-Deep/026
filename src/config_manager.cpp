/**
 * @file config_manager.cpp
 * @brief 配置管理模块实现
 * @author PortScanner Team
 * @date 2024
 */

#include "config_manager.h"
#include <functional>

namespace portscanner {

// ============================================================================
//  配置管理器实现
// ============================================================================

ConfigManager::ConfigManager() {
    initializeDefaultConfig();
    initializeDefaultUsers();
    initializeOperationPermissions();
    initializeScanTypePermissions();
}

void ConfigManager::initializeDefaultConfig() {
    // 通用配置
    ConfigItem item;
    
    item.key = "log.level";
    item.value = "info";
    item.description = "日志级别 (debug, info, warn, error)";
    item.min_permission = PermissionLevel::ADVANCED;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "log.file";
    item.value = "portscanner.log";
    item.description = "日志文件路径";
    item.min_permission = PermissionLevel::ADVANCED;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    // 扫描默认配置
    item.key = "scan.default_type";
    item.value = "tcp_connect";
    item.description = "默认扫描类型 (tcp_connect, tcp_syn, udp)";
    item.min_permission = PermissionLevel::ADVANCED;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "scan.default_timeout";
    item.value = "2000";
    item.description = "默认超时时间（毫秒）";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "scan.default_threads";
    item.value = "50";
    item.description = "默认线程数";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "scan.default_retries";
    item.value = "2";
    item.description = "默认重试次数";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    // 服务探测配置
    item.key = "service_detection.enabled";
    item.value = "true";
    item.description = "是否启用服务版本探测";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "service_detection.probing_enabled";
    item.value = "true";
    item.description = "是否启用主动探测";
    item.min_permission = PermissionLevel::ADVANCED;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    // 输出配置
    item.key = "output.default_format";
    item.value = "json";
    item.description = "默认输出格式 (json, xml, csv, txt, html)";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    item.key = "output.pretty_print";
    item.value = "true";
    item.description = "是否美化输出";
    item.min_permission = PermissionLevel::USER;
    item.is_readonly = false;
    m_config_items[item.key] = item;
    
    // 初始化默认扫描配置
    m_default_config.scan_type = ScanType::TCP_CONNECT;
    m_default_config.timeout_ms = 2000;
    m_default_config.max_threads = 50;
    m_default_config.max_retries = 2;
    m_default_config.scan_delay_ms = 0;
    m_default_config.packets_per_second = 0;
    m_default_config.detect_service = true;
    m_default_config.detect_os = false;
    m_default_config.resolve_hostname = true;
    m_default_config.skip_ping = false;
    m_default_config.fragment_size = 0;
    m_default_config.ttl = 64;
    m_default_config.source_port = 0;
}

void ConfigManager::initializeDefaultUsers() {
    // 创建默认管理员用户
    UserConfig admin;
    admin.username = "admin";
    admin.password_hash = hashPassword("admin123");
    admin.permission_level = PermissionLevel::ADMIN;
    admin.is_active = true;
    m_users["admin"] = admin;
    
    // 创建默认普通用户
    UserConfig user;
    user.username = "user";
    user.password_hash = hashPassword("user123");
    user.permission_level = PermissionLevel::USER;
    user.is_active = true;
    m_users["user"] = user;
    
    // 创建默认访客用户
    UserConfig guest;
    guest.username = "guest";
    guest.password_hash = hashPassword("guest");
    guest.permission_level = PermissionLevel::GUEST;
    guest.is_active = true;
    m_users["guest"] = guest;
}

void ConfigManager::initializeOperationPermissions() {
    // 定义各操作所需的最低权限
    m_operation_permissions["scan.create"] = PermissionLevel::USER;
    m_operation_permissions["scan.execute"] = PermissionLevel::USER;
    m_operation_permissions["scan.pause"] = PermissionLevel::USER;
    m_operation_permissions["scan.cancel"] = PermissionLevel::USER;
    m_operation_permissions["scan.view_results"] = PermissionLevel::GUEST;
    m_operation_permissions["scan.export_results"] = PermissionLevel::USER;
    
    m_operation_permissions["config.view"] = PermissionLevel::GUEST;
    m_operation_permissions["config.modify"] = PermissionLevel::ADVANCED;
    
    m_operation_permissions["user.create"] = PermissionLevel::ADMIN;
    m_operation_permissions["user.delete"] = PermissionLevel::ADMIN;
    m_operation_permissions["user.modify"] = PermissionLevel::ADMIN;
    m_operation_permissions["user.view"] = PermissionLevel::ADVANCED;
    
    m_operation_permissions["scan.use_syn"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_udp"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_fin"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_xmas"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_null"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_ack"] = PermissionLevel::ADVANCED;
    m_operation_permissions["scan.use_raw"] = PermissionLevel::ADMIN;
}

void ConfigManager::initializeScanTypePermissions() {
    // 定义各扫描类型所需的最低权限
    m_scan_type_permissions[ScanType::TCP_CONNECT] = PermissionLevel::USER;
    m_scan_type_permissions[ScanType::TCP_SYN] = PermissionLevel::ADVANCED;
    m_scan_type_permissions[ScanType::TCP_FIN] = PermissionLevel::ADVANCED;
    m_scan_type_permissions[ScanType::TCP_XMAS] = PermissionLevel::ADVANCED;
    m_scan_type_permissions[ScanType::TCP_NULL] = PermissionLevel::ADVANCED;
    m_scan_type_permissions[ScanType::UDP] = PermissionLevel::ADVANCED;
    m_scan_type_permissions[ScanType::TCP_ACK] = PermissionLevel::ADVANCED;
}

// ============================================================================
//  用户管理
// ============================================================================

bool ConfigManager::createUser(const std::string& username, 
                                 const std::string& password,
                                 PermissionLevel level,
                                 PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 检查权限 - 只有Admin可以创建用户
    if (!hasPermission(PermissionLevel::ADMIN, requester_level)) {
        return false;
    }
    
    // 检查用户是否已存在
    if (m_users.find(username) != m_users.end()) {
        return false;
    }
    
    UserConfig user;
    user.username = username;
    user.password_hash = hashPassword(password);
    user.permission_level = level;
    user.is_active = true;
    
    m_users[username] = user;
    return true;
}

bool ConfigManager::deleteUser(const std::string& username, 
                                 PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 检查权限 - 只有Admin可以删除用户
    if (!hasPermission(PermissionLevel::ADMIN, requester_level)) {
        return false;
    }
    
    // 不能删除admin用户
    if (username == "admin") {
        return false;
    }
    
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return false;
    }
    
    m_users.erase(it);
    return true;
}

PermissionLevel ConfigManager::authenticateUser(const std::string& username, 
                                                   const std::string& password) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return PermissionLevel::GUEST;
    }
    
    const UserConfig& user = it->second;
    if (!user.is_active) {
        return PermissionLevel::GUEST;
    }
    
    std::string password_hash = hashPassword(password);
    if (user.password_hash != password_hash) {
        return PermissionLevel::GUEST;
    }
    
    return user.permission_level;
}

bool ConfigManager::changeUserPermission(const std::string& username,
                                           PermissionLevel new_level,
                                           PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 检查权限 - 只有Admin可以修改权限
    if (!hasPermission(PermissionLevel::ADMIN, requester_level)) {
        return false;
    }
    
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return false;
    }
    
    it->second.permission_level = new_level;
    return true;
}

const UserConfig* ConfigManager::getUserConfig(const std::string& username) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_users.find(username);
    if (it == m_users.end()) {
        return nullptr;
    }
    
    return &(it->second);
}

// ============================================================================
//  配置项管理
// ============================================================================

std::string ConfigManager::getConfig(const std::string& key, 
                                       const std::string& default_value) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_config_items.find(key);
    if (it == m_config_items.end()) {
        return default_value;
    }
    
    return it->second.value;
}

int ConfigManager::getConfigInt(const std::string& key, int default_value) const {
    std::string value = getConfig(key, "");
    if (value.empty()) {
        return default_value;
    }
    
    try {
        return std::stoi(value);
    } catch (...) {
        return default_value;
    }
}

bool ConfigManager::getConfigBool(const std::string& key, bool default_value) const {
    std::string value = getConfig(key, "");
    if (value.empty()) {
        return default_value;
    }
    
    // 转换为小写比较
    std::string lower_value = value;
    std::transform(lower_value.begin(), lower_value.end(), 
                   lower_value.begin(), ::tolower);
    
    return (lower_value == "true" || lower_value == "1" || lower_value == "yes");
}

bool ConfigManager::setConfig(const std::string& key, 
                               const std::string& value,
                               PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_config_items.find(key);
    if (it == m_config_items.end()) {
        return false;
    }
    
    ConfigItem& item = it->second;
    
    // 检查是否只读
    if (item.is_readonly) {
        return false;
    }
    
    // 检查权限
    if (!hasPermission(item.min_permission, requester_level)) {
        return false;
    }
    
    item.value = value;
    return true;
}

bool ConfigManager::registerConfigItem(const ConfigItem& item,
                                         PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 只有Admin可以注册新配置项
    if (!hasPermission(PermissionLevel::ADMIN, requester_level)) {
        return false;
    }
    
    // 检查是否已存在
    if (m_config_items.find(item.key) != m_config_items.end()) {
        return false;
    }
    
    m_config_items[item.key] = item;
    return true;
}

// ============================================================================
//  扫描规则管理
// ============================================================================

bool ConfigManager::addScanRule(const ScanRule& rule,
                                  PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 只有Advanced以上可以添加规则
    if (!hasPermission(PermissionLevel::ADVANCED, requester_level)) {
        return false;
    }
    
    // 检查规则是否已存在
    if (m_scan_rules.find(rule.rule_name) != m_scan_rules.end()) {
        return false;
    }
    
    m_scan_rules[rule.rule_name] = rule;
    return true;
}

bool ConfigManager::removeScanRule(const std::string& rule_name,
                                     PermissionLevel requester_level) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 只有Advanced以上可以删除规则
    if (!hasPermission(PermissionLevel::ADVANCED, requester_level)) {
        return false;
    }
    
    auto it = m_scan_rules.find(rule_name);
    if (it == m_scan_rules.end()) {
        return false;
    }
    
    m_scan_rules.erase(it);
    return true;
}

const ScanRule* ConfigManager::getScanRule(const std::string& rule_name) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_scan_rules.find(rule_name);
    if (it == m_scan_rules.end()) {
        return nullptr;
    }
    
    return &(it->second);
}

std::vector<ScanRule> ConfigManager::getActiveScanRules() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<ScanRule> rules;
    for (const auto& pair : m_scan_rules) {
        if (pair.second.is_active) {
            rules.push_back(pair.second);
        }
    }
    
    return rules;
}

bool ConfigManager::validateTargetAgainstRules(const std::string& target,
                                                  uint16_t port,
                                                  ScanType scan_type) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // 如果没有规则，默认允许
    if (m_scan_rules.empty()) {
        return true;
    }
    
    for (const auto& pair : m_scan_rules) {
        const ScanRule& rule = pair.second;
        if (!rule.is_active) {
            continue;
        }
        
        // 检查允许的目标
        if (!rule.allowed_targets.empty()) {
            bool target_allowed = false;
            for (const auto& allowed : rule.allowed_targets) {
                if (target == allowed) {
                    target_allowed = true;
                    break;
                }
            }
            if (!target_allowed) {
                return false;
            }
        }
        
        // 检查排除的目标
        for (const auto& excluded : rule.excluded_targets) {
            if (target == excluded) {
                return false;
            }
        }
        
        // 检查允许的端口
        if (!rule.allowed_ports.empty()) {
            bool port_allowed = false;
            for (uint16_t allowed_port : rule.allowed_ports) {
                if (port == allowed_port) {
                    port_allowed = true;
                    break;
                }
            }
            if (!port_allowed) {
                return false;
            }
        }
        
        // 检查排除的端口
        for (uint16_t excluded_port : rule.excluded_ports) {
            if (port == excluded_port) {
                return false;
            }
        }
        
        // 检查允许的扫描类型
        if (!rule.allowed_scan_types.empty()) {
            bool type_allowed = false;
            for (ScanType allowed_type : rule.allowed_scan_types) {
                if (scan_type == allowed_type) {
                    type_allowed = true;
                    break;
                }
            }
            if (!type_allowed) {
                return false;
            }
        }
    }
    
    return true;
}

// ============================================================================
//  默认扫描配置
// ============================================================================

ScanConfig ConfigManager::getDefaultScanConfig() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_default_config;
}

bool ConfigManager::setDefaultScanConfig(const ScanConfig& config,
                                           PermissionLevel requester_level) {
    // 只有Advanced以上可以修改默认配置
    if (!hasPermission(PermissionLevel::ADVANCED, requester_level)) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(m_mutex);
    m_default_config = config;
    return true;
}

// ============================================================================
//  配置文件操作
// ============================================================================

bool ConfigManager::loadFromFile(const std::string& config_path) {
    // 简单实现 - 实际项目中应解析JSON/XML配置文件
    return true;
}

bool ConfigManager::saveToFile(const std::string& config_path) const {
    // 简单实现 - 实际项目中应序列化为JSON/XML
    return true;
}

// ============================================================================
//  权限检查
// ============================================================================

bool ConfigManager::checkPermission(const std::string& operation,
                                      PermissionLevel current_level) const {
    auto it = m_operation_permissions.find(operation);
    if (it == m_operation_permissions.end()) {
        // 如果没有定义操作权限，默认需要Admin权限
        return hasPermission(PermissionLevel::ADMIN, current_level);
    }
    
    return hasPermission(it->second, current_level);
}

bool ConfigManager::canUseScanType(ScanType scan_type,
                                     PermissionLevel current_level) const {
    auto it = m_scan_type_permissions.find(scan_type);
    if (it == m_scan_type_permissions.end()) {
        // 默认需要Admin权限
        return hasPermission(PermissionLevel::ADMIN, current_level);
    }
    
    return hasPermission(it->second, current_level);
}

PermissionLevel ConfigManager::getRequiredPermission(const std::string& operation) const {
    auto it = m_operation_permissions.find(operation);
    if (it == m_operation_permissions.end()) {
        return PermissionLevel::ADMIN;
    }
    
    return it->second;
}

// ============================================================================
//  私有辅助方法
// ============================================================================

std::string ConfigManager::hashPassword(const std::string& password) const {
    // 简单的哈希实现 - 实际项目中应使用bcrypt或Argon2
    // 这里使用简单的Base64-like编码作为示例
    std::hash<std::string> hasher;
    size_t hash_value = hasher(password);
    return std::to_string(hash_value);
}

std::vector<uint16_t> ConfigManager::parsePortRange(const std::string& port_range) const {
    std::vector<uint16_t> ports;
    
    std::stringstream ss(port_range);
    std::string token;
    
    while (std::getline(ss, token, ',')) {
        // 移除空格
        token.erase(0, token.find_first_not_of(" \t"));
        token.erase(token.find_last_not_of(" \t") + 1);
        
        size_t dash_pos = token.find('-');
        if (dash_pos != std::string::npos) {
            // 端口范围
            try {
                uint16_t start = static_cast<uint16_t>(std::stoi(token.substr(0, dash_pos)));
                uint16_t end = static_cast<uint16_t>(std::stoi(token.substr(dash_pos + 1)));
                
                for (uint16_t port = start; port <= end; ++port) {
                    ports.push_back(port);
                }
            } catch (...) {
                continue;
            }
        } else {
            // 单个端口
            try {
                uint16_t port = static_cast<uint16_t>(std::stoi(token));
                ports.push_back(port);
            } catch (...) {
                continue;
            }
        }
    }
    
    // 去重并排序
    std::sort(ports.begin(), ports.end());
    auto last = std::unique(ports.begin(), ports.end());
    ports.erase(last, ports.end());
    
    return ports;
}

} // namespace portscanner

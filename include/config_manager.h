/**
 * @file config_manager.h
 * @brief 配置管理模块头文件
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本模块负责管理应用程序的所有配置信息，包括：
 * 1. 用户权限管理
 * 2. 扫描规则配置
 * 3. 默认设置管理
 * 4. 配置文件的读写
 * 
 * 权限分级设计：
 * - Guest (0): 只读权限，仅可查看已完成的扫描结果
 * - User (1): 基础权限，可执行标准端口扫描
 * - Advanced (2): 高级权限，可使用高级扫描技术和自定义配置
 * - Admin (3): 管理员权限，可执行所有操作包括危险操作
 * 
 * @note
 * - 所有配置修改都需要进行权限检查
 * - 敏感操作需要管理员权限
 * - 配置文件使用JSON格式存储
 */

#ifndef PORTSCANNER_CONFIG_MANAGER_H
#define PORTSCANNER_CONFIG_MANAGER_H

#include "types.h"
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <set>
#include <algorithm>
#include <cctype>

namespace portscanner {

// ============================================================================
//  权限异常类
// ============================================================================

/**
 * @class PermissionDeniedException
 * @brief 权限拒绝异常类
 * @details 当用户尝试执行超出其权限范围的操作时抛出
 */
class PermissionDeniedException : public std::runtime_error {
public:
    explicit PermissionDeniedException(const std::string& message)
        : std::runtime_error(message) {}
};

// ============================================================================
//  配置项结构
// ============================================================================

/**
 * @struct ConfigItem
 * @brief 单个配置项结构体
 * @details 定义单个配置项的属性，包括权限要求
 */
struct ConfigItem {
    std::string key;                      ///< 配置项键名
    std::string value;                    ///< 配置项值
    std::string description;              ///< 配置项描述
    PermissionLevel min_permission;       ///< 修改此配置所需的最低权限
    bool is_readonly;                      ///< 是否只读
    
    ConfigItem() 
        : min_permission(PermissionLevel::GUEST)
        , is_readonly(false)
    {}
};

// ============================================================================
//  用户配置结构
// ============================================================================

/**
 * @struct UserConfig
 * @brief 用户配置结构体
 * @details 存储单个用户的配置信息
 */
struct UserConfig {
    std::string username;                 ///< 用户名
    std::string password_hash;            ///< 密码哈希（建议使用强哈希算法）
    PermissionLevel permission_level;     ///< 权限等级
    std::map<std::string, std::string> preferences; ///< 用户偏好设置
    bool is_active;                        ///< 用户是否激活
    
    UserConfig() 
        : permission_level(PermissionLevel::USER)
        , is_active(true)
    {}
};

// ============================================================================
//  扫描规则结构
// ============================================================================

/**
 * @struct ScanRule
 * @brief 扫描规则结构体
 * @details 定义自定义扫描规则，包括目标过滤、端口范围等
 */
struct ScanRule {
    std::string rule_name;                ///< 规则名称
    std::string description;              ///< 规则描述
    
    // 目标过滤规则
    std::vector<std::string> allowed_targets;   ///< 允许的目标
    std::vector<std::string> excluded_targets;  ///< 排除的目标
    
    // 端口规则
    std::vector<uint16_t> allowed_ports;        ///< 允许的端口
    std::vector<uint16_t> excluded_ports;       ///< 排除的端口
    
    // 扫描技术限制
    std::vector<ScanType> allowed_scan_types;   ///< 允许的扫描类型
    
    // 速率限制
    int max_threads_limit;              ///< 最大线程数限制
    int max_timeout_limit;              ///< 最大超时限制
    int min_scan_delay;                 ///< 最小扫描延迟
    
    bool is_active;                      ///< 规则是否激活
    
    ScanRule() 
        : max_threads_limit(100)
        , max_timeout_limit(30000)
        , min_scan_delay(0)
        , is_active(true)
    {}
};

// ============================================================================
//  配置管理器类
// ============================================================================

/**
 * @class ConfigManager
 * @brief 配置管理器类
 * @details 单例类，负责管理所有配置相关操作
 */
class ConfigManager {
public:
    // ========================================================================
    //  单例模式
    // ========================================================================
    
    /**
     * @brief 获取配置管理器单例实例
     * @return ConfigManager& 配置管理器引用
     */
    static ConfigManager& getInstance() {
        static ConfigManager instance;
        return instance;
    }
    
    // 禁止拷贝和移动
    ConfigManager(const ConfigManager&) = delete;
    ConfigManager& operator=(const ConfigManager&) = delete;
    ConfigManager(ConfigManager&&) = delete;
    ConfigManager& operator=(ConfigManager&&) = delete;
    
    // ========================================================================
    //  用户管理
    // ========================================================================
    
    /**
     * @brief 创建新用户
     * @param username 用户名
     * @param password 密码（明文，内部会进行哈希处理）
     * @param level 权限等级
     * @param requester_level 请求者的权限等级
     * @return true 创建成功
     * @return false 创建失败
     * 
     * @note 只有Admin权限可以创建用户
     */
    bool createUser(const std::string& username, 
                     const std::string& password,
                     PermissionLevel level,
                     PermissionLevel requester_level);
    
    /**
     * @brief 删除用户
     * @param username 要删除的用户名
     * @param requester_level 请求者的权限等级
     * @return true 删除成功
     * @return false 删除失败
     * 
     * @note 只有Admin权限可以删除用户
     */
    bool deleteUser(const std::string& username, 
                     PermissionLevel requester_level);
    
    /**
     * @brief 验证用户凭据
     * @param username 用户名
     * @param password 密码
     * @return PermissionLevel 用户权限等级，如果验证失败返回GUEST
     */
    PermissionLevel authenticateUser(const std::string& username, 
                                       const std::string& password);
    
    /**
     * @brief 修改用户权限
     * @param username 用户名
     * @param new_level 新的权限等级
     * @param requester_level 请求者的权限等级
     * @return true 修改成功
     * @return false 修改失败
     */
    bool changeUserPermission(const std::string& username,
                               PermissionLevel new_level,
                               PermissionLevel requester_level);
    
    /**
     * @brief 获取用户配置
     * @param username 用户名
     * @return const UserConfig* 用户配置指针，不存在返回nullptr
     */
    const UserConfig* getUserConfig(const std::string& username) const;
    
    // ========================================================================
    //  配置项管理
    // ========================================================================
    
    /**
     * @brief 获取配置项值
     * @param key 配置项键名
     * @param default_value 默认值
     * @return std::string 配置项值
     */
    std::string getConfig(const std::string& key, 
                           const std::string& default_value = "") const;
    
    /**
     * @brief 获取整数类型配置项
     * @param key 配置项键名
     * @param default_value 默认值
     * @return int 配置项整数值
     */
    int getConfigInt(const std::string& key, int default_value = 0) const;
    
    /**
     * @brief 获取布尔类型配置项
     * @param key 配置项键名
     * @param default_value 默认值
     * @return bool 配置项布尔值
     */
    bool getConfigBool(const std::string& key, bool default_value = false) const;
    
    /**
     * @brief 设置配置项值
     * @param key 配置项键名
     * @param value 配置项值
     * @param requester_level 请求者的权限等级
     * @return true 设置成功
     * @return false 设置失败（权限不足或配置项不存在）
     */
    bool setConfig(const std::string& key, 
                   const std::string& value,
                   PermissionLevel requester_level);
    
    /**
     * @brief 注册新的配置项
     * @param item 配置项结构体
     * @param requester_level 请求者的权限等级
     * @return true 注册成功
     * @return false 注册失败（配置项已存在或权限不足）
     */
    bool registerConfigItem(const ConfigItem& item,
                             PermissionLevel requester_level);
    
    // ========================================================================
    //  扫描规则管理
    // ========================================================================
    
    /**
     * @brief 添加扫描规则
     * @param rule 扫描规则
     * @param requester_level 请求者的权限等级
     * @return true 添加成功
     * @return false 添加失败
     */
    bool addScanRule(const ScanRule& rule,
                      PermissionLevel requester_level);
    
    /**
     * @brief 删除扫描规则
     * @param rule_name 规则名称
     * @param requester_level 请求者的权限等级
     * @return true 删除成功
     * @return false 删除失败
     */
    bool removeScanRule(const std::string& rule_name,
                         PermissionLevel requester_level);
    
    /**
     * @brief 获取扫描规则
     * @param rule_name 规则名称
     * @return const ScanRule* 扫描规则指针，不存在返回nullptr
     */
    const ScanRule* getScanRule(const std::string& rule_name) const;
    
    /**
     * @brief 获取所有激活的扫描规则
     * @return std::vector<ScanRule> 激活的扫描规则列表
     */
    std::vector<ScanRule> getActiveScanRules() const;
    
    /**
     * @brief 验证目标是否符合扫描规则
     * @param target 目标IP/网段
     * @param port 端口号
     * @param scan_type 扫描类型
     * @return true 符合规则
     * @return false 不符合规则（被禁止）
     */
    bool validateTargetAgainstRules(const std::string& target,
                                      uint16_t port,
                                      ScanType scan_type) const;
    
    // ========================================================================
    //  默认扫描配置
    // ========================================================================
    
    /**
     * @brief 获取默认扫描配置
     * @return ScanConfig 默认扫描配置
     */
    ScanConfig getDefaultScanConfig() const;
    
    /**
     * @brief 设置默认扫描配置
     * @param config 扫描配置
     * @param requester_level 请求者的权限等级
     * @return true 设置成功
     * @return false 设置失败
     */
    bool setDefaultScanConfig(const ScanConfig& config,
                               PermissionLevel requester_level);
    
    // ========================================================================
    //  配置文件操作
    // ========================================================================
    
    /**
     * @brief 从文件加载配置
     * @param config_path 配置文件路径
     * @return true 加载成功
     * @return false 加载失败
     */
    bool loadFromFile(const std::string& config_path);
    
    /**
     * @brief 保存配置到文件
     * @param config_path 配置文件路径
     * @return true 保存成功
     * @return false 保存失败
     */
    bool saveToFile(const std::string& config_path) const;
    
    // ========================================================================
    //  权限检查
    // ========================================================================
    
    /**
     * @brief 检查是否有权限执行指定操作
     * @param operation 操作名称
     * @param current_level 当前权限等级
     * @return true 有权限
     * @return false 无权限
     */
    bool checkPermission(const std::string& operation,
                          PermissionLevel current_level) const;
    
    /**
     * @brief 检查是否可以使用指定的扫描类型
     * @param scan_type 扫描类型
     * @param current_level 当前权限等级
     * @return true 可以使用
     * @return false 不可以使用
     */
    bool canUseScanType(ScanType scan_type,
                         PermissionLevel current_level) const;
    
    /**
     * @brief 获取操作所需的最低权限
     * @param operation 操作名称
     * @return PermissionLevel 最低权限等级
     */
    PermissionLevel getRequiredPermission(const std::string& operation) const;

private:
    // ========================================================================
    //  私有构造函数（单例模式）
    // ========================================================================
    
    ConfigManager();
    ~ConfigManager() = default;
    
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    mutable std::mutex m_mutex;                    ///< 互斥锁，保证线程安全
    
    std::map<std::string, ConfigItem> m_config_items; ///< 配置项映射表
    std::map<std::string, UserConfig> m_users;     ///< 用户配置映射表
    std::map<std::string, ScanRule> m_scan_rules;  ///< 扫描规则映射表
    
    ScanConfig m_default_config;                     ///< 默认扫描配置
    
    // 操作所需权限映射
    std::map<std::string, PermissionLevel> m_operation_permissions;
    
    // 扫描类型所需权限映射
    std::map<ScanType, PermissionLevel> m_scan_type_permissions;
    
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 初始化默认配置项
     */
    void initializeDefaultConfig();
    
    /**
     * @brief 初始化默认用户
     */
    void initializeDefaultUsers();
    
    /**
     * @brief 初始化操作权限映射
     */
    void initializeOperationPermissions();
    
    /**
     * @brief 初始化扫描类型权限映射
     */
    void initializeScanTypePermissions();
    
    /**
     * @brief 简单密码哈希函数（实际应用中应使用更强的哈希算法）
     * @param password 明文密码
     * @return std::string 哈希后的密码
     * 
     * @note 这是一个简单的哈希示例，生产环境应使用bcrypt或Argon2
     */
    std::string hashPassword(const std::string& password) const;
    
    /**
     * @brief 解析端口范围字符串
     * @param port_range 端口范围字符串（如 "1-1000,8080,9090"）
     * @return std::vector<uint16_t> 端口列表
     */
    std::vector<uint16_t> parsePortRange(const std::string& port_range) const;
};

// ============================================================================
//  全局配置访问宏
// ============================================================================

/**
 * @brief 便捷获取配置管理器实例
 */
#define CONFIG_MANAGER() portscanner::ConfigManager::getInstance()

/**
 * @brief 便捷获取配置项
 */
#define GET_CONFIG(key, default_value) CONFIG_MANAGER().getConfig(key, default_value)

/**
 * @brief 便捷获取整数配置项
 */
#define GET_CONFIG_INT(key, default_value) CONFIG_MANAGER().getConfigInt(key, default_value)

/**
 * @brief 便捷获取布尔配置项
 */
#define GET_CONFIG_BOOL(key, default_value) CONFIG_MANAGER().getConfigBool(key, default_value)

} // namespace portscanner

#endif // PORTSCANNER_CONFIG_MANAGER_H

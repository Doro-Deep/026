/**
 * @file task_manager.h
 * @brief 任务管理模块头文件
 * @author PortScanner Team
 * @date 2024
 * 
 * @description
 * 本模块负责管理扫描任务的生命周期，包括：
 * 1. 任务创建、排队、执行
 * 2. 任务暂停、继续、取消
 * 3. 任务进度跟踪
 * 4. 多任务并发控制
 * 
 * 任务状态机：
 * PENDING -> RUNNING -> COMPLETED
 *              |
 *              v
 *            PAUSED -> RUNNING (继续)
 *              |
 *              v
 *           CANCELLED
 * 
 * @note
 * - 所有任务操作都是线程安全的
 * - 支持任务优先级队列
 * - 支持任务回调通知
 */

#ifndef PORTSCANNER_TASK_MANAGER_H
#define PORTSCANNER_TASK_MANAGER_H

#include "types.h"
#include <thread>
#include <condition_variable>
#include <queue>
#include <functional>
#include <chrono>
#include <atomic>
#include <unordered_map>
#include <memory>
#include <list>

namespace portscanner {

// ============================================================================
//  前向声明
// ============================================================================

class Task;
class TaskManager;

// ============================================================================
//  任务回调类型定义
// ============================================================================

/**
 * @typedef TaskCallback
 * @brief 任务回调函数类型
 * @param task 任务指针
 */
using TaskCallback = std::function<void(Task* task)>;

/**
 * @typedef ProgressCallback
 * @brief 进度回调函数类型
 * @param task 任务指针
 * @param progress 进度信息
 */
using ProgressCallback = std::function<void(Task* task, const ProgressInfo& progress)>;

/**
 * @typedef ResultCallback
 * @brief 结果回调函数类型
 * @param task 任务指针
 * @param host_result 主机扫描结果
 */
using ResultCallback = std::function<void(Task* task, const HostResult& host_result)>;

// ============================================================================
//  任务接口类
// ============================================================================

/**
 * @class Task
 * @brief 任务基类
 * @details 所有扫描任务都应继承此类
 */
class Task {
public:
    // ========================================================================
    //  构造与析构
    // ========================================================================
    
    /**
     * @brief 构造函数
     * @param id 任务ID
     * @param name 任务名称
     */
    Task(const std::string& id, const std::string& name = "");
    
    /**
     * @brief 析构函数
     */
    virtual ~Task() = default;
    
    // ========================================================================
    //  任务执行接口
    // ========================================================================
    
    /**
     * @brief 执行任务
     * @details 纯虚函数，子类必须实现具体的扫描逻辑
     */
    virtual void execute() = 0;
    
    /**
     * @brief 暂停任务
     * @return true 暂停成功
     * @return false 暂停失败
     */
    virtual bool pause();
    
    /**
     * @brief 继续任务
     * @return true 继续成功
     * @return false 继续失败
     */
    virtual bool resume();
    
    /**
     * @brief 取消任务
     * @return true 取消成功
     * @return false 取消失败
     */
    virtual bool cancel();
    
    // ========================================================================
    //  状态查询
    // ========================================================================
    
    /**
     * @brief 获取任务ID
     * @return const std::string& 任务ID
     */
    const std::string& getId() const { return m_id; }
    
    /**
     * @brief 获取任务名称
     * @return const std::string& 任务名称
     */
    const std::string& getName() const { return m_name; }
    
    /**
     * @brief 获取任务状态
     * @return TaskStatus 任务状态
     */
    TaskStatus getStatus() const;
    
    /**
     * @brief 获取任务进度
     * @return ProgressInfo 进度信息
     */
    ProgressInfo getProgress() const;
    
    /**
     * @brief 获取任务统计信息
     * @return ScanStatistics 统计信息
     */
    ScanStatistics getStatistics() const;
    
    /**
     * @brief 获取任务错误信息
     * @return const std::string& 错误信息
     */
    const std::string& getErrorMessage() const { return m_error_message; }
    
    /**
     * @brief 获取任务创建时间
     * @return std::chrono::system_clock::time_point 创建时间
     */
    std::chrono::system_clock::time_point getCreateTime() const {
        return m_create_time;
    }
    
    /**
     * @brief 获取任务开始时间
     * @return std::chrono::system_clock::time_point 开始时间
     */
    std::chrono::system_clock::time_point getStartTime() const {
        return m_start_time;
    }
    
    /**
     * @brief 获取任务结束时间
     * @return std::chrono::system_clock::time_point 结束时间
     */
    std::chrono::system_clock::time_point getEndTime() const {
        return m_end_time;
    }
    
    /**
     * @brief 获取任务执行时长
     * @return std::chrono::milliseconds 执行时长（毫秒）
     */
    std::chrono::milliseconds getDuration() const;
    
    // ========================================================================
    //  回调设置
    // ========================================================================
    
    /**
     * @brief 设置任务开始回调
     * @param callback 回调函数
     */
    void setOnStart(TaskCallback callback) { m_on_start = callback; }
    
    /**
     * @brief 设置任务暂停回调
     * @param callback 回调函数
     */
    void setOnPause(TaskCallback callback) { m_on_pause = callback; }
    
    /**
     * @brief 设置任务继续回调
     * @param callback 回调函数
     */
    void setOnResume(TaskCallback callback) { m_on_resume = callback; }
    
    /**
     * @brief 设置任务完成回调
     * @param callback 回调函数
     */
    void setOnComplete(TaskCallback callback) { m_on_complete = callback; }
    
    /**
     * @brief 设置任务取消回调
     * @param callback 回调函数
     */
    void setOnCancel(TaskCallback callback) { m_on_cancel = callback; }
    
    /**
     * @brief 设置任务失败回调
     * @param callback 回调函数
     */
    void setOnError(TaskCallback callback) { m_on_error = callback; }
    
    /**
     * @brief 设置进度更新回调
     * @param callback 回调函数
     */
    void setOnProgress(ProgressCallback callback) { m_on_progress = callback; }
    
    /**
     * @brief 设置结果回调
     * @param callback 回调函数
     */
    void setOnResult(ResultCallback callback) { m_on_result = callback; }

protected:
    // ========================================================================
    //  状态更新（供子类使用）
    // ========================================================================
    
    /**
     * @brief 设置任务状态
     * @param status 新状态
     */
    void setStatus(TaskStatus status);
    
    /**
     * @brief 更新进度
     * @param progress 新的进度信息
     */
    void updateProgress(const ProgressInfo& progress);
    
    /**
     * @brief 更新统计信息
     * @param stats 新的统计信息
     */
    void updateStatistics(const ScanStatistics& stats);
    
    /**
     * @brief 设置错误信息
     * @param message 错误信息
     */
    void setErrorMessage(const std::string& message) {
        m_error_message = message;
    }
    
    /**
     * @brief 通知结果
     * @param result 主机扫描结果
     */
    void notifyResult(const HostResult& result);
    
    /**
     * @brief 检查是否请求暂停
     * @return true 已请求暂停
     */
    bool isPauseRequested() const { return m_pause_requested.load(); }
    
    /**
     * @brief 检查是否请求取消
     * @return true 已请求取消
     */
    bool isCancelRequested() const { return m_cancel_requested.load(); }
    
    /**
     * @brief 等待暂停或取消
     * @details 在暂停状态下等待，直到被继续或取消
     * @return true 应该继续执行，false 应该取消
     */
    bool waitForResumeOrCancel();

private:
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    std::string m_id;                                    ///< 任务ID
    std::string m_name;                                  ///< 任务名称
    
    std::atomic<TaskStatus> m_status;                    ///< 任务状态
    std::atomic<bool> m_pause_requested;                 ///< 暂停请求标志
    std::atomic<bool> m_cancel_requested;                ///< 取消请求标志
    
    ProgressInfo m_progress;                             ///< 进度信息
    ScanStatistics m_statistics;                         ///< 统计信息
    std::string m_error_message;                         ///< 错误信息
    
    // 时间戳
    std::chrono::system_clock::time_point m_create_time; ///< 创建时间
    std::chrono::system_clock::time_point m_start_time;  ///< 开始时间
    std::chrono::system_clock::time_point m_end_time;    ///< 结束时间
    
    // 回调函数
    TaskCallback m_on_start;
    TaskCallback m_on_pause;
    TaskCallback m_on_resume;
    TaskCallback m_on_complete;
    TaskCallback m_on_cancel;
    TaskCallback m_on_error;
    ProgressCallback m_on_progress;
    ResultCallback m_on_result;
    
    // 同步原语
    mutable std::mutex m_mutex;
    std::condition_variable m_pause_condition;
    
    // ========================================================================
    //  友元声明
    // ========================================================================
    
    friend class TaskManager;
};

// ============================================================================
//  扫描任务类
// ============================================================================

/**
 * @class ScanTask
 * @brief 端口扫描任务类
 * @details 实现具体的端口扫描逻辑
 */
class ScanTask : public Task {
public:
    // ========================================================================
    //  构造与析构
    // ========================================================================
    
    /**
     * @brief 构造函数
     * @param id 任务ID
     * @param config 扫描配置
     * @param name 任务名称
     */
    ScanTask(const std::string& id, 
              const ScanConfig& config,
              const std::string& name = "");
    
    /**
     * @brief 析构函数
     */
    ~ScanTask() override = default;
    
    // ========================================================================
    //  任务执行
    // ========================================================================
    
    /**
     * @brief 执行扫描任务
     */
    void execute() override;
    
    // ========================================================================
    //  结果获取
    // ========================================================================
    
    /**
     * @brief 获取所有主机的扫描结果
     * @return std::vector<HostResult> 扫描结果列表
     */
    std::vector<HostResult> getResults() const;
    
    /**
     * @brief 获取扫描配置
     * @return const ScanConfig& 扫描配置
     */
    const ScanConfig& getConfig() const { return m_config; }

private:
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    ScanConfig m_config;                              ///< 扫描配置
    std::vector<HostResult> m_results;                ///< 扫描结果
    mutable std::mutex m_results_mutex;               ///< 结果互斥锁
    
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 扫描单个主机
     * @param target 目标IP地址
     * @return HostResult 主机扫描结果
     */
    HostResult scanHost(const std::string& target);
    
    /**
     * @brief 检查主机是否存活
     * @param target 目标IP地址
     * @return true 主机存活
     * @return false 主机不存活
     */
    bool isHostAlive(const std::string& target);
    
    /**
     * @brief 扫描单个端口
     * @param target 目标IP地址
     * @param port 端口号
     * @return ScanResult 端口扫描结果
     */
    ScanResult scanPort(const std::string& target, uint16_t port);
    
    /**
     * @brief TCP Connect扫描
     * @param target 目标IP地址
     * @param port 端口号
     * @return PortStatus 端口状态
     */
    PortStatus tcpConnectScan(const std::string& target, uint16_t port);
    
    /**
     * @brief TCP SYN扫描
     * @param target 目标IP地址
     * @param port 端口号
     * @return PortStatus 端口状态
     */
    PortStatus tcpSynScan(const std::string& target, uint16_t port);
    
    /**
     * @brief UDP扫描
     * @param target 目标IP地址
     * @param port 端口号
     * @return PortStatus 端口状态
     */
    PortStatus udpScan(const std::string& target, uint16_t port);
    
    /**
     * @brief 识别服务版本
     * @param target 目标IP地址
     * @param port 端口号
     * @param result [in,out] 扫描结果
     */
    void identifyService(const std::string& target, 
                          uint16_t port,
                          ScanResult& result);
};

// ============================================================================
//  任务比较器（用于优先级队列）
// ============================================================================

/**
 * @struct TaskPriorityComparer
 * @brief 任务优先级比较器
 * @details 用于优先级队列的排序
 */
struct TaskPriorityComparer {
    int operator()(const std::shared_ptr<Task>& a, 
                    const std::shared_ptr<Task>& b) {
        // 简单的FIFO策略，可根据需要扩展为优先级队列
        return false;
    }
};

// ============================================================================
//  任务管理器类
// ============================================================================

/**
 * @class TaskManager
 * @brief 任务管理器类
 * @details 单例类，管理所有扫描任务
 */
class TaskManager {
public:
    // ========================================================================
    //  单例模式
    // ========================================================================
    
    /**
     * @brief 获取任务管理器单例实例
     * @return TaskManager& 任务管理器引用
     */
    static TaskManager& getInstance() {
        static TaskManager instance;
        return instance;
    }
    
    // 禁止拷贝和移动
    TaskManager(const TaskManager&) = delete;
    TaskManager& operator=(const TaskManager&) = delete;
    TaskManager(TaskManager&&) = delete;
    TaskManager& operator=(TaskManager&&) = delete;
    
    // ========================================================================
    //  任务管理
    // ========================================================================
    
    /**
     * @brief 提交任务
     * @param task 任务智能指针
     * @return true 提交成功
     * @return false 提交失败
     */
    bool submitTask(std::shared_ptr<Task> task);
    
    /**
     * @brief 获取任务
     * @param task_id 任务ID
     * @return std::shared_ptr<Task> 任务指针，不存在返回nullptr
     */
    std::shared_ptr<Task> getTask(const std::string& task_id);
    
    /**
     * @brief 取消任务
     * @param task_id 任务ID
     * @return true 取消成功
     * @return false 取消失败
     */
    bool cancelTask(const std::string& task_id);
    
    /**
     * @brief 暂停任务
     * @param task_id 任务ID
     * @return true 暂停成功
     * @return false 暂停失败
     */
    bool pauseTask(const std::string& task_id);
    
    /**
     * @brief 继续任务
     * @param task_id 任务ID
     * @return true 继续成功
     * @return false 继续失败
     */
    bool resumeTask(const std::string& task_id);
    
    /**
     * @brief 删除任务
     * @param task_id 任务ID
     * @return true 删除成功
     * @return false 删除失败
     */
    bool removeTask(const std::string& task_id);
    
    // ========================================================================
    //  批量操作
    // ========================================================================
    
    /**
     * @brief 取消所有任务
     */
    void cancelAllTasks();
    
    /**
     * @brief 暂停所有任务
     */
    void pauseAllTasks();
    
    /**
     * @brief 继续所有暂停的任务
     */
    void resumeAllTasks();
    
    // ========================================================================
    //  状态查询
    // ========================================================================
    
    /**
     * @brief 获取所有任务列表
     * @return std::vector<std::shared_ptr<Task>> 任务列表
     */
    std::vector<std::shared_ptr<Task>> getAllTasks() const;
    
    /**
     * @brief 获取指定状态的任务列表
     * @param status 任务状态
     * @return std::vector<std::shared_ptr<Task>> 任务列表
     */
    std::vector<std::shared_ptr<Task>> getTasksByStatus(TaskStatus status) const;
    
    /**
     * @brief 获取活跃任务数
     * @return size_t 活跃任务数
     */
    size_t getActiveTaskCount() const;
    
    /**
     * @brief 获取等待任务数
     * @return size_t 等待任务数
     */
    size_t getPendingTaskCount() const;
    
    // ========================================================================
    //  线程池控制
    // ========================================================================
    
    /**
     * @brief 设置最大并发任务数
     * @param max_threads 最大并发数
     */
    void setMaxConcurrentTasks(size_t max_threads);
    
    /**
     * @brief 获取最大并发任务数
     * @return size_t 最大并发数
     */
    size_t getMaxConcurrentTasks() const { return m_max_concurrent_tasks; }
    
    /**
     * @brief 启动任务管理器
     */
    void start();
    
    /**
     * @brief 停止任务管理器
     * @param wait_for_tasks 是否等待所有任务完成
     */
    void stop(bool wait_for_tasks = true);
    
    /**
     * @brief 检查是否正在运行
     * @return true 正在运行
     * @return false 已停止
     */
    bool isRunning() const { return m_running.load(); }

private:
    // ========================================================================
    //  私有构造函数
    // ========================================================================
    
    TaskManager();
    ~TaskManager();
    
    // ========================================================================
    //  私有成员变量
    // ========================================================================
    
    std::atomic<bool> m_running;                         ///< 运行状态标志
    size_t m_max_concurrent_tasks;                       ///< 最大并发任务数
    
    // 任务存储
    std::unordered_map<std::string, std::shared_ptr<Task>> m_tasks; ///< 所有任务
    std::queue<std::shared_ptr<Task>> m_pending_tasks;              ///< 等待队列
    std::list<std::shared_ptr<Task>> m_running_tasks;               ///< 运行中任务
    
    // 线程相关
    std::vector<std::thread> m_worker_threads;            ///< 工作线程池
    std::thread m_monitor_thread;                          ///< 监控线程
    
    // 同步原语
    mutable std::mutex m_tasks_mutex;
    mutable std::mutex m_queue_mutex;
    std::condition_variable m_queue_condition;
    
    // ========================================================================
    //  私有辅助方法
    // ========================================================================
    
    /**
     * @brief 工作线程主函数
     */
    void workerLoop();
    
    /**
     * @brief 监控线程主函数
     */
    void monitorLoop();
    
    /**
     * @brief 从队列获取下一个任务
     * @return std::shared_ptr<Task> 任务指针
     */
    std::shared_ptr<Task> getNextTask();
    
    /**
     * @brief 执行任务
     * @param task 任务指针
     */
    void executeTask(std::shared_ptr<Task> task);
};

// ============================================================================
//  全局任务管理访问宏
// ============================================================================

/**
 * @brief 便捷获取任务管理器实例
 */
#define TASK_MANAGER() portscanner::TaskManager::getInstance()

} // namespace portscanner

#endif // PORTSCANNER_TASK_MANAGER_H

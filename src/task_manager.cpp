/**
 * @file task_manager.cpp
 * @brief 任务管理模块实现
 * @author PortScanner Team
 * @date 2024
 */

#include "task_manager.h"
#include "network_utils.h"
#include "service_detector.h"
#include <algorithm>

namespace portscanner {

// ============================================================================
//  任务基类实现
// ============================================================================

Task::Task(const std::string& id, const std::string& name)
    : m_id(id)
    , m_name(name.empty() ? "Task_" + id : name)
    , m_status(TaskStatus::PENDING)
    , m_pause_requested(false)
    , m_cancel_requested(false)
    , m_create_time(std::chrono::system_clock::now())
{
}

bool Task::pause() {
    TaskStatus expected = TaskStatus::RUNNING;
    if (m_status.compare_exchange_strong(expected, TaskStatus::PAUSED)) {
        m_pause_requested = true;
        if (m_on_pause) {
            m_on_pause(this);
        }
        return true;
    }
    return false;
}

bool Task::resume() {
    TaskStatus expected = TaskStatus::PAUSED;
    if (m_status.compare_exchange_strong(expected, TaskStatus::RUNNING)) {
        m_pause_requested = false;
        m_pause_condition.notify_all();
        if (m_on_resume) {
            m_on_resume(this);
        }
        return true;
    }
    return false;
}

bool Task::cancel() {
    m_cancel_requested = true;
    m_pause_condition.notify_all();
    
    TaskStatus current_status = m_status.load();
    if (current_status == TaskStatus::RUNNING || current_status == TaskStatus::PAUSED) {
        m_status = TaskStatus::CANCELLED;
        if (m_on_cancel) {
            m_on_cancel(this);
        }
        return true;
    } else if (current_status == TaskStatus::PENDING) {
        m_status = TaskStatus::CANCELLED;
        return true;
    }
    
    return false;
}

TaskStatus Task::getStatus() const {
    return m_status.load();
}

ProgressInfo Task::getProgress() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_progress;
}

ScanStatistics Task::getStatistics() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_statistics;
}

std::chrono::milliseconds Task::getDuration() const {
    if (m_status == TaskStatus::PENDING) {
        return std::chrono::milliseconds(0);
    }
    
    auto end_time = (m_status == TaskStatus::RUNNING || m_status == TaskStatus::PAUSED)
        ? std::chrono::system_clock::now()
        : m_end_time;
    
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        end_time - m_start_time
    );
}

void Task::setStatus(TaskStatus status) {
    m_status = status;
}

void Task::updateProgress(const ProgressInfo& progress) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_progress = progress;
    
    if (m_on_progress) {
        m_on_progress(this, progress);
    }
}

void Task::updateStatistics(const ScanStatistics& stats) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_statistics = stats;
}

void Task::notifyResult(const HostResult& result) {
    if (m_on_result) {
        m_on_result(this, result);
    }
}

bool Task::waitForResumeOrCancel() {
    std::unique_lock<std::mutex> lock(m_mutex);
    
    while (m_pause_requested && !m_cancel_requested) {
        m_pause_condition.wait(lock);
    }
    
    return !m_cancel_requested;
}

// ============================================================================
//  扫描任务实现
// ============================================================================

ScanTask::ScanTask(const std::string& id, 
                     const ScanConfig& config,
                     const std::string& name)
    : Task(id, name)
    , m_config(config)
{
}

void ScanTask::execute() {
    // 开始执行
    setStatus(TaskStatus::RUNNING);
    m_start_time = std::chrono::system_clock::now();
    
    if (m_on_start) {
        m_on_start(this);
    }
    
    try {
        // 展开所有目标
        std::vector<std::string> all_targets;
        for (const auto& target : m_config.targets) {
            // 检查是否是CIDR格式
            if (target.find('/') != std::string::npos && NetworkUtils::isValidCIDR(target)) {
                auto ips = NetworkUtils::parseCIDR(target);
                all_targets.insert(all_targets.end(), ips.begin(), ips.end());
            } else if (NetworkUtils::isValidIP(target)) {
                all_targets.push_back(target);
            } else {
                // 尝试解析域名
                auto ips = NetworkUtils::resolveHostname(target);
                all_targets.insert(all_targets.end(), ips.begin(), ips.end());
            }
        }
        
        // 初始化进度
        ProgressInfo progress;
        progress.total_items = all_targets.size() * m_config.ports.size();
        progress.completed_items = 0;
        progress.percentage = 0.0;
        progress.current_target = 0;
        updateProgress(progress);
        
        // 初始化统计
        ScanStatistics stats;
        stats.total_targets = all_targets.size();
        updateStatistics(stats);
        
        // 扫描每个目标
        for (size_t i = 0; i < all_targets.size(); ++i) {
            const std::string& target = all_targets[i];
            
            // 检查是否需要暂停
            if (isPauseRequested()) {
                if (!waitForResumeOrCancel()) {
                    // 被取消
                    setStatus(TaskStatus::CANCELLED);
                    if (m_on_cancel) {
                        m_on_cancel(this);
                    }
                    return;
                }
            }
            
            // 检查是否被取消
            if (isCancelRequested()) {
                setStatus(TaskStatus::CANCELLED);
                if (m_on_cancel) {
                    m_on_cancel(this);
                }
                return;
            }
            
            // 更新当前目标
            progress.current_target = static_cast<size_t>(i);
            updateProgress(progress);
            
            // 扫描主机
            HostResult host_result = scanHost(target);
            
            // 保存结果
            {
                std::lock_guard<std::mutex> lock(m_results_mutex);
                m_results.push_back(host_result);
            }
            
            // 通知结果
            notifyResult(host_result);
            
            // 更新统计
            if (host_result.is_alive) {
                stats.alive_targets++;
            }
            stats.total_ports_scanned += host_result.ports.size();
            
            for (const auto& port : host_result.ports) {
                if (port.status == PortStatus::OPEN) {
                    stats.open_ports++;
                } else if (port.status == PortStatus::CLOSED) {
                    stats.closed_ports++;
                } else if (port.status == PortStatus::FILTERED) {
                    stats.filtered_ports++;
                }
                
                if (port.service_identified) {
                    stats.services_identified++;
                }
                
                progress.completed_items++;
            }
            
            // 更新进度百分比
            progress.percentage = progress.total_items > 0 
                ? (static_cast<double>(progress.completed_items) / progress.total_items) * 100.0
                : 0.0;
            
            updateProgress(progress);
            updateStatistics(stats);
            
            // 扫描延迟（速率控制）
            if (m_config.scan_delay_ms > 0) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds(m_config.scan_delay_ms)
                );
            }
        }
        
        // 完成
        m_end_time = std::chrono::system_clock::now();
        setStatus(TaskStatus::COMPLETED);
        
        if (m_on_complete) {
            m_on_complete(this);
        }
        
    } catch (const std::exception& e) {
        setErrorMessage(e.what());
        setStatus(TaskStatus::FAILED);
        m_end_time = std::chrono::system_clock::now();
        
        if (m_on_error) {
            m_on_error(this);
        }
    }
}

std::vector<HostResult> ScanTask::getResults() const {
    std::lock_guard<std::mutex> lock(m_results_mutex);
    return m_results;
}

HostResult ScanTask::scanHost(const std::string& target) {
    HostResult result;
    result.ip_address = target;
    result.scan_start_time = std::chrono::system_clock::now();
    
    // 存活检测
    if (m_config.skip_ping) {
        result.is_alive = true;
    } else {
        result.is_alive = isHostAlive(target);
    }
    
    // 解析主机名
    if (m_config.resolve_hostname) {
        // 简化：不进行反向解析以节省时间
        result.hostname = target;
    }
    
    // 扫描端口
    if (result.is_alive || m_config.skip_ping) {
        // 多线程扫描端口
        std::vector<std::thread> port_threads;
        std::mutex result_mutex;
        
        size_t thread_count = std::min(
            static_cast<size_t>(m_config.max_threads),
            m_config.ports.size()
        );
        
        size_t ports_per_thread = m_config.ports.size() / thread_count;
        size_t remaining_ports = m_config.ports.size() % thread_count;
        
        size_t start_index = 0;
        for (size_t t = 0; t < thread_count; ++t) {
            size_t end_index = start_index + ports_per_thread;
            if (t < remaining_ports) {
                end_index++;
            }
            
            port_threads.emplace_back([this, &target, &result, &result_mutex, start_index, end_index]() {
                for (size_t i = start_index; i < end_index; ++i) {
                    uint16_t port = m_config.ports[i];
                    ScanResult port_result = scanPort(target, port);
                    
                    {
                        std::lock_guard<std::mutex> lock(result_mutex);
                        result.ports.push_back(port_result);
                    }
                }
            });
            
            start_index = end_index;
        }
        
        // 等待所有线程完成
        for (auto& t : port_threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        
        // 按端口号排序
        std::sort(result.ports.begin(), result.ports.end(),
            [](const ScanResult& a, const ScanResult& b) {
                return a.port < b.port;
            }
        );
    }
    
    result.scan_end_time = std::chrono::system_clock::now();
    return result;
}

bool ScanTask::isHostAlive(const std::string& target) {
    // 简化实现：尝试连接到几个常用端口
    std::vector<uint16_t> test_ports = {80, 443, 22, 21, 25, 3389};
    
    for (uint16_t port : test_ports) {
        SocketType sock = NetworkUtils::createTCPSocket(false);
        if (sock == INVALID_SOCKET_VALUE) {
            continue;
        }
        
        SocketRAII sock_raii(sock);
        
        if (NetworkUtils::connectWithTimeout(sock, target, port, 1000)) {
            return true;
        }
    }
    
    // 简化：如果没有任何端口响应，假设主机不存活
    // 实际项目中应该使用ICMP Echo (Ping)
    return false;
}

ScanResult ScanTask::scanPort(const std::string& target, uint16_t port) {
    auto start_time = std::chrono::high_resolution_clock::now();
    
    ScanResult result;
    result.port = port;
    result.protocol = (m_config.scan_type == ScanType::UDP) ? "udp" : "tcp";
    result.status = PortStatus::UNKNOWN;
    
    // 重试逻辑：总共尝试 max_retries + 1 次
    // 只要有一次返回 OPEN，就认为是开放的
    int attempts = m_config.max_retries + 1;
    
    for (int attempt = 0; attempt < attempts; ++attempt) {
        PortStatus current_status = PortStatus::UNKNOWN;
        
        // 根据扫描类型执行不同的扫描
        switch (m_config.scan_type) {
            case ScanType::TCP_CONNECT:
                current_status = tcpConnectScan(target, port);
                break;
                
            case ScanType::TCP_SYN:
                current_status = tcpSynScan(target, port);
                break;
                
            case ScanType::UDP:
                current_status = udpScan(target, port);
                break;
                
            case ScanType::TCP_FIN:
            case ScanType::TCP_XMAS:
            case ScanType::TCP_NULL:
            case ScanType::TCP_ACK:
            default:
                // 其他扫描类型需要原始Socket，这里简化处理
                current_status = PortStatus::UNKNOWN;
                break;
        }
        
        result.status = current_status;
        
        // 如果端口是开放的，不需要重试
        if (current_status == PortStatus::OPEN) {
            break;
        }
        
        // 如果不是最后一次尝试，短暂延迟后重试
        if (attempt < attempts - 1) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    
    // 如果端口开放且需要探测服务
    if (result.status == PortStatus::OPEN && m_config.detect_service) {
        identifyService(target, port, result);
    }
    
    // 根据知名端口设置默认服务名
    if (result.service_name.empty()) {
        result.service_name = NetworkUtils::getWellKnownService(port, result.protocol);
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    result.scan_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        end_time - start_time
    );
    
    return result;
}

PortStatus ScanTask::tcpConnectScan(const std::string& target, uint16_t port) {
    SocketType sock = NetworkUtils::createTCPSocket(false);
    if (sock == INVALID_SOCKET_VALUE) {
        return PortStatus::UNKNOWN;
    }
    
    SocketRAII sock_raii(sock);
    
    if (NetworkUtils::connectWithTimeout(sock, target, port, m_config.timeout_ms)) {
        return PortStatus::OPEN;
    }
    
    // 检查错误类型确定端口状态
    // 简化实现：超时可能是过滤的，其他错误可能是关闭的
    return PortStatus::CLOSED;
}

PortStatus ScanTask::tcpSynScan(const std::string& target, uint16_t port) {
    // 简化实现：SYN扫描需要原始Socket权限
    // 这里降级为TCP Connect扫描
    return tcpConnectScan(target, port);
}

PortStatus ScanTask::udpScan(const std::string& target, uint16_t port) {
    // 简化实现：UDP扫描复杂且需要额外处理
    return PortStatus::UNKNOWN;
}

void ScanTask::identifyService(const std::string& target, 
                                 uint16_t port,
                                 ScanResult& result) {
    ServiceDetector& detector = getServiceDetector();
    
    ServiceDetectionResult detection = detector.detectService(
        target, port, result.protocol, m_config.timeout_ms
    );
    
    if (detection.confidence > 50) {
        result.service_name = detection.service_name;
        result.service_version = detection.service_version;
        result.banner = detection.banner;
        result.service_identified = true;
    }
}

// ============================================================================
//  任务管理器实现
// ============================================================================

TaskManager::TaskManager()
    : m_running(false)
    , m_max_concurrent_tasks(4)
{
}

TaskManager::~TaskManager() {
    if (m_running) {
        stop(true);
    }
}

bool TaskManager::submitTask(std::shared_ptr<Task> task) {
    if (!task) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    
    // 检查任务ID是否已存在
    if (m_tasks.find(task->getId()) != m_tasks.end()) {
        return false;
    }
    
    m_tasks[task->getId()] = task;
    
    {
        std::lock_guard<std::mutex> queue_lock(m_queue_mutex);
        m_pending_tasks.push(task);
        m_queue_condition.notify_one();
    }
    
    return true;
}

std::shared_ptr<Task> TaskManager::getTask(const std::string& task_id) {
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    
    auto it = m_tasks.find(task_id);
    if (it == m_tasks.end()) {
        return nullptr;
    }
    
    return it->second;
}

bool TaskManager::cancelTask(const std::string& task_id) {
    std::shared_ptr<Task> task = getTask(task_id);
    if (!task) {
        return false;
    }
    
    return task->cancel();
}

bool TaskManager::pauseTask(const std::string& task_id) {
    std::shared_ptr<Task> task = getTask(task_id);
    if (!task) {
        return false;
    }
    
    return task->pause();
}

bool TaskManager::resumeTask(const std::string& task_id) {
    std::shared_ptr<Task> task = getTask(task_id);
    if (!task) {
        return false;
    }
    
    return task->resume();
}

bool TaskManager::removeTask(const std::string& task_id) {
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    
    auto it = m_tasks.find(task_id);
    if (it == m_tasks.end()) {
        return false;
    }
    
    TaskStatus status = it->second->getStatus();
    if (status == TaskStatus::RUNNING) {
        return false;
    }
    
    m_tasks.erase(it);
    return true;
}

void TaskManager::cancelAllTasks() {
    std::vector<std::shared_ptr<Task>> tasks;
    
    {
        std::lock_guard<std::mutex> lock(m_tasks_mutex);
        for (auto& pair : m_tasks) {
            tasks.push_back(pair.second);
        }
    }
    
    for (auto& task : tasks) {
        task->cancel();
    }
}

void TaskManager::pauseAllTasks() {
    std::vector<std::shared_ptr<Task>> tasks;
    
    {
        std::lock_guard<std::mutex> lock(m_tasks_mutex);
        for (auto& pair : m_tasks) {
            tasks.push_back(pair.second);
        }
    }
    
    for (auto& task : tasks) {
        task->pause();
    }
}

void TaskManager::resumeAllTasks() {
    std::vector<std::shared_ptr<Task>> tasks;
    
    {
        std::lock_guard<std::mutex> lock(m_tasks_mutex);
        for (auto& pair : m_tasks) {
            tasks.push_back(pair.second);
        }
    }
    
    for (auto& task : tasks) {
        if (task->getStatus() == TaskStatus::PAUSED) {
            task->resume();
        }
    }
}

std::vector<std::shared_ptr<Task>> TaskManager::getAllTasks() const {
    std::vector<std::shared_ptr<Task>> tasks;
    
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    for (const auto& pair : m_tasks) {
        tasks.push_back(pair.second);
    }
    
    return tasks;
}

std::vector<std::shared_ptr<Task>> TaskManager::getTasksByStatus(TaskStatus status) const {
    std::vector<std::shared_ptr<Task>> tasks;
    
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    for (const auto& pair : m_tasks) {
        if (pair.second->getStatus() == status) {
            tasks.push_back(pair.second);
        }
    }
    
    return tasks;
}

size_t TaskManager::getActiveTaskCount() const {
    size_t count = 0;
    
    std::lock_guard<std::mutex> lock(m_tasks_mutex);
    for (const auto& pair : m_tasks) {
        TaskStatus status = pair.second->getStatus();
        if (status == TaskStatus::RUNNING || status == TaskStatus::PAUSED) {
            count++;
        }
    }
    
    return count;
}

size_t TaskManager::getPendingTaskCount() const {
    std::lock_guard<std::mutex> lock(m_queue_mutex);
    return m_pending_tasks.size();
}

void TaskManager::setMaxConcurrentTasks(size_t max_threads) {
    m_max_concurrent_tasks = max_threads;
}

void TaskManager::start() {
    if (m_running) {
        return;
    }
    
    m_running = true;
    
    // 创建工作线程
    for (size_t i = 0; i < m_max_concurrent_tasks; ++i) {
        m_worker_threads.emplace_back([this]() {
            workerLoop();
        });
    }
    
    // 创建监控线程
    m_monitor_thread = std::thread([this]() {
        monitorLoop();
    });
}

void TaskManager::stop(bool wait_for_tasks) {
    if (!m_running) {
        return;
    }
    
    if (!wait_for_tasks) {
        cancelAllTasks();
    }
    
    m_running = false;
    m_queue_condition.notify_all();
    
    // 等待工作线程
    for (auto& t : m_worker_threads) {
        if (t.joinable()) {
            t.join();
        }
    }
    m_worker_threads.clear();
    
    // 等待监控线程
    if (m_monitor_thread.joinable()) {
        m_monitor_thread.join();
    }
}

void TaskManager::workerLoop() {
    while (m_running) {
        std::shared_ptr<Task> task = getNextTask();
        
        if (!task) {
            continue;
        }
        
        // 执行任务
        executeTask(task);
    }
}

void TaskManager::monitorLoop() {
    while (m_running) {
        // 监控线程 - 可用于收集统计、清理已完成任务等
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

std::shared_ptr<Task> TaskManager::getNextTask() {
    std::unique_lock<std::mutex> lock(m_queue_mutex);
    
    while (m_pending_tasks.empty() && m_running) {
        m_queue_condition.wait(lock);
    }
    
    if (!m_running || m_pending_tasks.empty()) {
        return nullptr;
    }
    
    std::shared_ptr<Task> task = m_pending_tasks.front();
    m_pending_tasks.pop();
    
    {
        std::lock_guard<std::mutex> running_lock(m_tasks_mutex);
        m_running_tasks.push_back(task);
    }
    
    return task;
}

void TaskManager::executeTask(std::shared_ptr<Task> task) {
    if (!task) {
        return;
    }
    
    // 执行任务
    task->execute();
    
    // 从运行列表移除
    {
        std::lock_guard<std::mutex> lock(m_tasks_mutex);
        m_running_tasks.remove(task);
    }
}

} // namespace portscanner

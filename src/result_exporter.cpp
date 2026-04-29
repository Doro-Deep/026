/**
 * @file result_exporter.cpp
 * @brief 结果导出模块实现
 * @author PortScanner Team
 * @date 2024
 */

#include "result_exporter.h"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace portscanner {

// ============================================================================
//  主要导出方法
// ============================================================================

bool ResultExporter::exportResult(const HostResult& result, 
                                     const ExportConfig& config) {
    std::vector<HostResult> results;
    results.push_back(result);
    return exportResults(results, config);
}

bool ResultExporter::exportResults(const std::vector<HostResult>& results,
                                      const ExportConfig& config) {
    if (config.output_path.empty()) {
        return false;
    }
    
    std::string content = exportToString(results, config.format, config.pretty_print);
    if (content.empty()) {
        return false;
    }
    
    return writeFile(config.output_path, content);
}

std::string ResultExporter::exportToString(const std::vector<HostResult>& results,
                                              ExportFormat format,
                                              bool pretty_print) {
    ExportConfig config;
    config.format = format;
    config.pretty_print = pretty_print;
    config.include_statistics = true;
    
    switch (format) {
        case ExportFormat::JSON:
            return exportToJSON(results, config);
        case ExportFormat::XML:
            return exportToXML(results, config);
        case ExportFormat::CSV:
            return exportToCSV(results, config);
        case ExportFormat::TXT:
            return exportToTXT(results, config);
        case ExportFormat::HTML:
            return exportToHTML(results, config);
        case ExportFormat::NESSUS:
            return exportToNessus(results, config);
        default:
            return "";
    }
}

// ============================================================================
//  JSON导出
// ============================================================================

std::string ResultExporter::exportToJSON(const std::vector<HostResult>& results,
                                            const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    
    std::stringstream ss;
    
    ss << "{";
    
    // 元数据
    if (config.pretty_print) {
        ss << "\n  \"metadata\": {\n";
        ss << "    \"title\": \"" << escapeJSON(config.report_title) << "\",\n";
        ss << "    \"generated_by\": \"" << escapeJSON(config.generated_by) << "\",\n";
        ss << "    \"generated_at\": \"" << escapeJSON(getCurrentTimeString()) << "\"\n";
        ss << "  },\n";
    } else {
        ss << "\"metadata\":{\"title\":\"" << escapeJSON(config.report_title)
           << "\",\"generated_by\":\"" << escapeJSON(config.generated_by)
           << "\",\"generated_at\":\"" << escapeJSON(getCurrentTimeString()) << "\"},";
    }
    
    // 统计信息
    if (config.include_statistics) {
        ScanStatistics stats = generateStatistics(filtered_results);
        
        if (config.pretty_print) {
            ss << "  \"statistics\": {\n";
            ss << "    \"total_targets\": " << stats.total_targets << ",\n";
            ss << "    \"alive_targets\": " << stats.alive_targets << ",\n";
            ss << "    \"total_ports_scanned\": " << stats.total_ports_scanned << ",\n";
            ss << "    \"open_ports\": " << stats.open_ports << ",\n";
            ss << "    \"closed_ports\": " << stats.closed_ports << ",\n";
            ss << "    \"filtered_ports\": " << stats.filtered_ports << ",\n";
            ss << "    \"services_identified\": " << stats.services_identified << ",\n";
            ss << "    \"elapsed_time_seconds\": " << stats.elapsed_time.count() << ",\n";
            ss << "    \"ports_per_second\": " << stats.ports_per_second << "\n";
            ss << "  },\n";
        } else {
            ss << "\"statistics\":{\"total_targets\":" << stats.total_targets
               << ",\"alive_targets\":" << stats.alive_targets
               << ",\"total_ports_scanned\":" << stats.total_ports_scanned
               << ",\"open_ports\":" << stats.open_ports
               << ",\"closed_ports\":" << stats.closed_ports
               << ",\"filtered_ports\":" << stats.filtered_ports
               << ",\"services_identified\":" << stats.services_identified
               << ",\"elapsed_time_seconds\":" << stats.elapsed_time.count()
               << ",\"ports_per_second\":" << stats.ports_per_second << "},";
        }
    }
    
    // 结果数组
    if (config.pretty_print) {
        ss << "  \"hosts\": [\n";
    } else {
        ss << "\"hosts\":[";
    }
    
    for (size_t i = 0; i < filtered_results.size(); ++i) {
        const HostResult& host = filtered_results[i];
        
        if (config.pretty_print) {
            ss << "    {\n";
            ss << "      \"ip_address\": \"" << escapeJSON(host.ip_address) << "\",\n";
            ss << "      \"hostname\": \"" << escapeJSON(host.hostname) << "\",\n";
            ss << "      \"is_alive\": " << (host.is_alive ? "true" : "false") << ",\n";
            ss << "      \"os_info\": \"" << escapeJSON(host.os_info) << "\",\n";
            ss << "      \"ports\": [\n";
        } else {
            ss << "{\"ip_address\":\"" << escapeJSON(host.ip_address)
               << "\",\"hostname\":\"" << escapeJSON(host.hostname)
               << "\",\"is_alive\":" << (host.is_alive ? "true" : "false")
               << ",\"os_info\":\"" << escapeJSON(host.os_info)
               << "\",\"ports\":[";
        }
        
        // 端口结果
        bool first_port = true;
        for (const ScanResult& port : host.ports) {
            if (!config.filter.matches(port)) {
                continue;
            }
            
            if (!first_port) {
                ss << (config.pretty_print ? ",\n" : ",");
            }
            first_port = false;
            
            if (config.pretty_print) {
                ss << "        {\n";
                ss << "          \"port\": " << port.port << ",\n";
                ss << "          \"status\": \"" << escapeJSON(portStatusToString(port.status)) << "\",\n";
                ss << "          \"protocol\": \"" << escapeJSON(port.protocol) << "\",\n";
                ss << "          \"service_name\": \"" << escapeJSON(port.service_name) << "\",\n";
                ss << "          \"service_version\": \"" << escapeJSON(port.service_version) << "\",\n";
                ss << "          \"banner\": \"" << escapeJSON(port.banner) << "\",\n";
                ss << "          \"service_identified\": " << (port.service_identified ? "true" : "false") << ",\n";
                ss << "          \"scan_time_ms\": " << port.scan_time.count() << "\n";
                ss << "        }";
            } else {
                ss << "{\"port\":" << port.port
                   << ",\"status\":\"" << escapeJSON(portStatusToString(port.status))
                   << "\",\"protocol\":\"" << escapeJSON(port.protocol)
                   << "\",\"service_name\":\"" << escapeJSON(port.service_name)
                   << "\",\"service_version\":\"" << escapeJSON(port.service_version)
                   << "\",\"banner\":\"" << escapeJSON(port.banner)
                   << "\",\"service_identified\":" << (port.service_identified ? "true" : "false")
                   << ",\"scan_time_ms\":" << port.scan_time.count() << "}";
            }
        }
        
        if (config.pretty_print) {
            ss << "\n      ]\n";
            ss << "    }" << (i < filtered_results.size() - 1 ? "," : "") << "\n";
        } else {
            ss << "]}" << (i < filtered_results.size() - 1 ? "," : "");
        }
    }
    
    if (config.pretty_print) {
        ss << "  ]\n";
        ss << "}\n";
    } else {
        ss << "]}";
    }
    
    return ss.str();
}

// ============================================================================
//  XML导出
// ============================================================================

std::string ResultExporter::exportToXML(const std::vector<HostResult>& results,
                                           const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    
    std::stringstream ss;
    
    ss << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    ss << "<portscanner_report>\n";
    
    // 元数据
    ss << "  <metadata>\n";
    ss << "    <title>" << escapeXML(config.report_title) << "</title>\n";
    ss << "    <generated_by>" << escapeXML(config.generated_by) << "</generated_by>\n";
    ss << "    <generated_at>" << escapeXML(getCurrentTimeString()) << "</generated_at>\n";
    ss << "  </metadata>\n";
    
    // 统计信息
    if (config.include_statistics) {
        ScanStatistics stats = generateStatistics(filtered_results);
        ss << "  <statistics>\n";
        ss << "    <total_targets>" << stats.total_targets << "</total_targets>\n";
        ss << "    <alive_targets>" << stats.alive_targets << "</alive_targets>\n";
        ss << "    <total_ports_scanned>" << stats.total_ports_scanned << "</total_ports_scanned>\n";
        ss << "    <open_ports>" << stats.open_ports << "</open_ports>\n";
        ss << "    <closed_ports>" << stats.closed_ports << "</closed_ports>\n";
        ss << "    <filtered_ports>" << stats.filtered_ports << "</filtered_ports>\n";
        ss << "    <services_identified>" << stats.services_identified << "</services_identified>\n";
        ss << "    <elapsed_time_seconds>" << stats.elapsed_time.count() << "</elapsed_time_seconds>\n";
        ss << "  </statistics>\n";
    }
    
    // 主机结果
    ss << "  <hosts>\n";
    for (const HostResult& host : filtered_results) {
        ss << "    <host>\n";
        ss << "      <ip_address>" << escapeXML(host.ip_address) << "</ip_address>\n";
        if (!host.hostname.empty()) {
            ss << "      <hostname>" << escapeXML(host.hostname) << "</hostname>\n";
        }
        ss << "      <is_alive>" << (host.is_alive ? "true" : "false") << "</is_alive>\n";
        if (!host.os_info.empty()) {
            ss << "      <os_info>" << escapeXML(host.os_info) << "</os_info>\n";
        }
        
        ss << "      <ports>\n";
        for (const ScanResult& port : host.ports) {
            if (!config.filter.matches(port)) {
                continue;
            }
            
            ss << "        <port number=\"" << port.port << "\" status=\"" 
               << escapeXML(portStatusToString(port.status)) << "\">\n";
            ss << "          <protocol>" << escapeXML(port.protocol) << "</protocol>\n";
            if (!port.service_name.empty()) {
                ss << "          <service_name>" << escapeXML(port.service_name) << "</service_name>\n";
            }
            if (!port.service_version.empty()) {
                ss << "          <service_version>" << escapeXML(port.service_version) << "</service_version>\n";
            }
            if (!port.banner.empty()) {
                ss << "          <banner><![CDATA[" << port.banner << "]]></banner>\n";
            }
            ss << "          <service_identified>" << (port.service_identified ? "true" : "false") << "</service_identified>\n";
            ss << "          <scan_time_ms>" << port.scan_time.count() << "</scan_time_ms>\n";
            ss << "        </port>\n";
        }
        ss << "      </ports>\n";
        ss << "    </host>\n";
    }
    ss << "  </hosts>\n";
    ss << "</portscanner_report>\n";
    
    return ss.str();
}

// ============================================================================
//  CSV导出
// ============================================================================

std::string ResultExporter::exportToCSV(const std::vector<HostResult>& results,
                                           const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    
    std::stringstream ss;
    
    // CSV头部
    ss << "IP Address,Hostname,Port,Status,Protocol,Service Name,Service Version,Banner,Service Identified,Scan Time (ms)\n";
    
    // 数据行
    for (const HostResult& host : filtered_results) {
        for (const ScanResult& port : host.ports) {
            if (!config.filter.matches(port)) {
                continue;
            }
            
            ss << escapeCSV(host.ip_address) << ","
               << escapeCSV(host.hostname) << ","
               << port.port << ","
               << escapeCSV(portStatusToString(port.status)) << ","
               << escapeCSV(port.protocol) << ","
               << escapeCSV(port.service_name) << ","
               << escapeCSV(port.service_version) << ","
               << escapeCSV(port.banner) << ","
               << (port.service_identified ? "true" : "false") << ","
               << port.scan_time.count() << "\n";
        }
    }
    
    return ss.str();
}

// ============================================================================
//  TXT导出
// ============================================================================

std::string ResultExporter::exportToTXT(const std::vector<HostResult>& results,
                                           const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    
    std::stringstream ss;
    
    ss << "============================================================\n";
    ss << "  " << config.report_title << "\n";
    ss << "============================================================\n";
    ss << "Generated by: " << config.generated_by << "\n";
    ss << "Generated at: " << getCurrentTimeString() << "\n\n";
    
    // 统计信息
    if (config.include_statistics) {
        ScanStatistics stats = generateStatistics(filtered_results);
        ss << "--- Scan Statistics ---\n";
        ss << "Total targets:     " << stats.total_targets << "\n";
        ss << "Alive targets:     " << stats.alive_targets << "\n";
        ss << "Total ports:       " << stats.total_ports_scanned << "\n";
        ss << "Open ports:        " << stats.open_ports << "\n";
        ss << "Closed ports:      " << stats.closed_ports << "\n";
        ss << "Filtered ports:    " << stats.filtered_ports << "\n";
        ss << "Services identified: " << stats.services_identified << "\n";
        ss << "\n";
    }
    
    // 结果详情
    ss << "--- Scan Results ---\n\n";
    
    for (const HostResult& host : filtered_results) {
        ss << "Host: " << host.ip_address;
        if (!host.hostname.empty()) {
            ss << " (" << host.hostname << ")";
        }
        ss << "\n";
        ss << "Status: " << (host.is_alive ? "ALIVE" : "DOWN") << "\n";
        
        if (!host.os_info.empty()) {
            ss << "OS: " << host.os_info << "\n";
        }
        
        bool has_matching_ports = false;
        for (const ScanResult& port : host.ports) {
            if (config.filter.matches(port)) {
                has_matching_ports = true;
                break;
            }
        }
        
        if (has_matching_ports) {
            ss << "  PORT      STATUS    PROTOCOL  SERVICE         VERSION\n";
            ss << "  ----      ------    --------  -------         -------\n";
            
            for (const ScanResult& port : host.ports) {
                if (!config.filter.matches(port)) {
                    continue;
                }
                
                ss << "  " << std::setw(6) << std::left << port.port
                   << std::setw(10) << std::left << portStatusToString(port.status)
                   << std::setw(10) << std::left << port.protocol
                   << std::setw(16) << std::left << (port.service_name.empty() ? "unknown" : port.service_name)
                   << (port.service_version.empty() ? "n/a" : port.service_version)
                   << "\n";
                
                if (!port.banner.empty() && config.pretty_print) {
                    ss << "    Banner: " << port.banner << "\n";
                }
            }
        } else {
            ss << "  No matching ports found.\n";
        }
        
        ss << "\n";
    }
    
    return ss.str();
}

// ============================================================================
//  HTML导出
// ============================================================================

std::string ResultExporter::exportToHTML(const std::vector<HostResult>& results,
                                            const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    ScanStatistics stats = generateStatistics(filtered_results);
    
    std::stringstream ss;
    
    ss << "<!DOCTYPE html>\n";
    ss << "<html lang=\"en\">\n";
    ss << "<head>\n";
    ss << "  <meta charset=\"UTF-8\">\n";
    ss << "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n";
    ss << "  <title>" << config.report_title << "</title>\n";
    ss << generateHTMLStyle();
    ss << "</head>\n";
    ss << "<body>\n";
    
    // 头部
    ss << "  <header>\n";
    ss << "    <h1>" << config.report_title << "</h1>\n";
    ss << "    <p class=\"subtitle\">Generated by " << config.generated_by 
       << " at " << getCurrentTimeString() << "</p>\n";
    ss << "  </header>\n";
    
    // 统计信息
    if (config.include_statistics) {
        ss << generateHTMLStats(stats);
    }
    
    // 结果表格
    ss << "  <section class=\"results\">\n";
    ss << "    <h2>Scan Results</h2>\n";
    ss << generateHTMLTable(filtered_results);
    ss << "  </section>\n";
    
    // 页脚
    ss << "  <footer>\n";
    ss << "    <p>&copy; 2024 PortScanner Tool</p>\n";
    ss << "  </footer>\n";
    
    ss << "</body>\n";
    ss << "</html>\n";
    
    return ss.str();
}

std::string ResultExporter::generateHTMLStyle() {
    std::stringstream ss;
    
    ss << "  <style>\n";
    ss << "    * { margin: 0; padding: 0; box-sizing: border-box; }\n";
    ss << "    body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #f5f5f5; color: #333; line-height: 1.6; }\n";
    ss << "    header { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 2rem; text-align: center; }\n";
    ss << "    header h1 { font-size: 2.5rem; margin-bottom: 0.5rem; }\n";
    ss << "    .subtitle { font-size: 1rem; opacity: 0.9; }\n";
    ss << "    .stats { background: white; margin: 2rem auto; padding: 2rem; max-width: 1000px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }\n";
    ss << "    .stats h2 { color: #667eea; margin-bottom: 1.5rem; text-align: center; }\n";
    ss << "    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; }\n";
    ss << "    .stat-card { background: #f8f9fa; padding: 1.5rem; border-radius: 8px; text-align: center; border-left: 4px solid #667eea; }\n";
    ss << "    .stat-card .number { font-size: 2rem; font-weight: bold; color: #667eea; }\n";
    ss << "    .stat-card .label { font-size: 0.9rem; color: #666; }\n";
    ss << "    .results { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }\n";
    ss << "    .results h2 { color: #333; margin-bottom: 1rem; }\n";
    ss << "    table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }\n";
    ss << "    thead { background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; }\n";
    ss << "    th, td { padding: 1rem; text-align: left; border-bottom: 1px solid #eee; }\n";
    ss << "    th { font-weight: 600; }\n";
    ss << "    tbody tr:hover { background: #f8f9fa; }\n";
    ss << "    .status-open { color: #28a745; font-weight: bold; }\n";
    ss << "    .status-closed { color: #dc3545; }\n";
    ss << "    .status-filtered { color: #ffc107; }\n";
    ss << "    .host-section { margin-bottom: 2rem; }\n";
    ss << "    .host-header { background: #667eea; color: white; padding: 1rem; border-radius: 8px 8px 0 0; margin-top: 1rem; }\n";
    ss << "    .host-header h3 { display: inline; margin-right: 1rem; }\n";
    ss << "    .host-status { display: inline-block; padding: 0.25rem 0.75rem; border-radius: 20px; font-size: 0.85rem; font-weight: bold; }\n";
    ss << "    .status-alive { background: #28a745; }\n";
    ss << "    .status-down { background: #dc3545; }\n";
    ss << "    footer { text-align: center; padding: 2rem; color: #666; background: white; margin-top: 2rem; }\n";
    ss << "    @media (max-width: 768px) { .stats-grid { grid-template-columns: 1fr; } table { font-size: 0.85rem; } th, td { padding: 0.5rem; } }\n";
    ss << "  </style>\n";
    
    return ss.str();
}

std::string ResultExporter::generateHTMLTable(const std::vector<HostResult>& results) {
    std::stringstream ss;
    
    for (const HostResult& host : results) {
        ss << "    <div class=\"host-section\">\n";
        ss << "      <div class=\"host-header\">\n";
        ss << "        <h3>" << host.ip_address;
        if (!host.hostname.empty()) {
            ss << " (" << host.hostname << ")";
        }
        ss << "</h3>\n";
        ss << "        <span class=\"host-status " << (host.is_alive ? "status-alive" : "status-down") << "\">\n";
        ss << "          " << (host.is_alive ? "ALIVE" : "DOWN") << "\n";
        ss << "        </span>\n";
        ss << "      </div>\n";
        
        bool has_ports = false;
        for (const ScanResult& port : host.ports) {
            if (!port.banner.empty() || port.status != PortStatus::UNKNOWN) {
                has_ports = true;
                break;
            }
        }
        
        if (has_ports) {
            ss << "      <table>\n";
            ss << "        <thead>\n";
            ss << "          <tr>\n";
            ss << "            <th>Port</th>\n";
            ss << "            <th>Status</th>\n";
            ss << "            <th>Protocol</th>\n";
            ss << "            <th>Service</th>\n";
            ss << "            <th>Version</th>\n";
            ss << "            <th>Banner</th>\n";
            ss << "          </tr>\n";
            ss << "        </thead>\n";
            ss << "        <tbody>\n";
            
            for (const ScanResult& port : host.ports) {
                std::string status_class;
                if (port.status == PortStatus::OPEN) {
                    status_class = "status-open";
                } else if (port.status == PortStatus::CLOSED) {
                    status_class = "status-closed";
                } else if (port.status == PortStatus::FILTERED) {
                    status_class = "status-filtered";
                } else {
                    status_class = "";
                }
                
                ss << "          <tr>\n";
                ss << "            <td>" << port.port << "</td>\n";
                ss << "            <td class=\"" << status_class << "\">" 
                   << portStatusToString(port.status) << "</td>\n";
                ss << "            <td>" << port.protocol << "</td>\n";
                ss << "            <td>" << (port.service_name.empty() ? "unknown" : port.service_name) << "</td>\n";
                ss << "            <td>" << (port.service_version.empty() ? "-" : port.service_version) << "</td>\n";
                ss << "            <td>" << (port.banner.empty() ? "-" : port.banner) << "</td>\n";
                ss << "          </tr>\n";
            }
            
            ss << "        </tbody>\n";
            ss << "      </table>\n";
        } else {
            ss << "      <div style=\"background: white; padding: 1rem; border-radius: 0 0 8px 8px;\">\n";
            ss << "        <p>No port details available.</p>\n";
            ss << "      </div>\n";
        }
        
        ss << "    </div>\n";
    }
    
    return ss.str();
}

std::string ResultExporter::generateHTMLStats(const ScanStatistics& stats) {
    std::stringstream ss;
    
    ss << "  <section class=\"stats\">\n";
    ss << "    <h2>Scan Statistics</h2>\n";
    ss << "    <div class=\"stats-grid\">\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.total_targets << "</div>\n";
    ss << "        <div class=\"label\">Total Targets</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.alive_targets << "</div>\n";
    ss << "        <div class=\"label\">Alive Targets</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.total_ports_scanned << "</div>\n";
    ss << "        <div class=\"label\">Total Ports</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.open_ports << "</div>\n";
    ss << "        <div class=\"label\">Open Ports</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.closed_ports << "</div>\n";
    ss << "        <div class=\"label\">Closed Ports</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.filtered_ports << "</div>\n";
    ss << "        <div class=\"label\">Filtered Ports</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.services_identified << "</div>\n";
    ss << "        <div class=\"label\">Services Identified</div>\n";
    ss << "      </div>\n";
    
    ss << "      <div class=\"stat-card\">\n";
    ss << "        <div class=\"number\">" << stats.elapsed_time.count() << "</div>\n";
    ss << "        <div class=\"label\">Seconds Elapsed</div>\n";
    ss << "      </div>\n";
    
    ss << "    </div>\n";
    ss << "  </section>\n";
    
    return ss.str();
}

// ============================================================================
//  Nessus导出
// ============================================================================

std::string ResultExporter::exportToNessus(const std::vector<HostResult>& results,
                                              const ExportConfig& config) {
    std::vector<HostResult> filtered_results = filterResults(results, config.filter);
    
    std::stringstream ss;
    
    ss << "<?xml version=\"1.0\" ?>\n";
    ss << "<NessusClientData_v2>\n";
    ss << "  <Policy>\n";
    ss << "    <policyName>PortScanner Custom Policy</policyName>\n";
    ss << "    <Preferences>\n";
    ss << "      <ServerPreferences>\n";
    ss << "        <preference>\n";
    ss << "          <name>checks_read_timeout</name>\n";
    ss << "          <value>5</value>\n";
    ss << "        </preference>\n";
    ss << "      </ServerPreferences>\n";
    ss << "    </Preferences>\n";
    ss << "    <FamilySelection>\n";
    ss << "      <FamilyItem>\n";
    ss << "        <FamilyName>Port scanners</FamilyName>\n";
    ss << "        <Status>enabled</Status>\n";
    ss << "      </FamilyItem>\n";
    ss << "    </FamilySelection>\n";
    ss << "  </Policy>\n";
    
    ss << "  <Report name=\"" << escapeXML(config.report_title) << "\">\n";
    
    for (const HostResult& host : filtered_results) {
        ss << "    <ReportHost name=\"" << escapeXML(host.ip_address) << "\">\n";
        
        if (!host.hostname.empty()) {
            ss << "      <HostProperties>\n";
            ss << "        <tag name=\"host-fqdn\">" << escapeXML(host.hostname) << "</tag>\n";
            ss << "      </HostProperties>\n";
        }
        
        for (const ScanResult& port : host.ports) {
            if (!config.filter.matches(port)) {
                continue;
            }
            
            if (port.status == PortStatus::OPEN) {
                ss << "      <ReportItem port=\"" << port.port << "\" "
                   << "svc_name=\"" << escapeXML(port.service_name) << "\" "
                   << "protocol=\"" << escapeXML(port.protocol) << "\" "
                   << "severity=\"0\">\n";
                
                ss << "        <plugin_output>\n";
                if (!port.banner.empty()) {
                    ss << "          Service banner: " << escapeXML(port.banner) << "\n";
                }
                if (!port.service_version.empty()) {
                    ss << "          Version: " << escapeXML(port.service_version) << "\n";
                }
                ss << "        </plugin_output>\n";
                
                ss << "        <plugin_name>Service Detection</plugin_name>\n";
                ss << "        <plugin_id>100000</plugin_id>\n";
                ss << "      </ReportItem>\n";
            }
        }
        
        ss << "    </ReportHost>\n";
    }
    
    ss << "  </Report>\n";
    ss << "</NessusClientData_v2>\n";
    
    return ss.str();
}

// ============================================================================
//  统计信息生成
// ============================================================================

ScanStatistics ResultExporter::generateStatistics(const std::vector<HostResult>& results) {
    ScanStatistics stats;
    
    stats.total_targets = results.size();
    
    for (const HostResult& host : results) {
        if (host.is_alive) {
            stats.alive_targets++;
        }
        
        stats.total_ports_scanned += host.ports.size();
        
        for (const ScanResult& port : host.ports) {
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
        }
    }
    
    return stats;
}

// ============================================================================
//  私有辅助方法
// ============================================================================

std::string ResultExporter::escapeJSON(const std::string& str) {
    std::string result;
    result.reserve(str.length());
    
    for (char c : str) {
        switch (c) {
            case '\"': result += "\\\""; break;
            case '\\': result += "\\\\"; break;
            case '\b': result += "\\b"; break;
            case '\f': result += "\\f"; break;
            case '\n': result += "\\n"; break;
            case '\r': result += "\\r"; break;
            case '\t': result += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    result += buf;
                } else {
                    result += c;
                }
        }
    }
    
    return result;
}

std::string ResultExporter::escapeXML(const std::string& str) {
    std::string result;
    result.reserve(str.length() + str.length() / 4);
    
    for (char c : str) {
        switch (c) {
            case '&': result += "&amp;"; break;
            case '<': result += "&lt;"; break;
            case '>': result += "&gt;"; break;
            case '\"': result += "&quot;"; break;
            case '\'': result += "&apos;"; break;
            default: result += c;
        }
    }
    
    return result;
}

std::string ResultExporter::escapeCSV(const std::string& str) {
    bool needs_quotes = (str.find(',') != std::string::npos) ||
                         (str.find('\"') != std::string::npos) ||
                         (str.find('\n') != std::string::npos) ||
                         (str.find('\r') != std::string::npos);
    
    if (!needs_quotes) {
        return str;
    }
    
    std::string result = "\"";
    for (char c : str) {
        if (c == '\"') {
            result += "\"\"";
        } else {
            result += c;
        }
    }
    result += "\"";
    
    return result;
}

std::string ResultExporter::getCurrentTimeString() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_time = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&now_time), "%Y-%m-%d %H:%M:%S");
    
    return ss.str();
}

bool ResultExporter::writeFile(const std::string& path, const std::string& content) {
    std::ofstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }
    
    file << content;
    file.close();
    
    return file.good();
}

std::vector<HostResult> ResultExporter::filterResults(
    const std::vector<HostResult>& results,
    const ExportFilter& filter) {
    
    std::vector<HostResult> filtered;
    
    for (const HostResult& host : results) {
        if (!filter.matches(host)) {
            continue;
        }
        
        HostResult filtered_host = host;
        filtered_host.ports.clear();
        
        for (const ScanResult& port : host.ports) {
            if (filter.matches(port)) {
                filtered_host.ports.push_back(port);
            }
        }
        
        filtered.push_back(filtered_host);
    }
    
    return filtered;
}

} // namespace portscanner

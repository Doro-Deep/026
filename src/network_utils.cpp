/**
 * @file network_utils.cpp
 * @brief 网络工具模块实现
 * @author PortScanner Team
 * @date 2024
 */

#include "network_utils.h"
#include <random>
#include <chrono>
#include <algorithm>
#include <cstring>

#ifdef _WIN32
#else
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <netdb.h>
#endif

namespace portscanner {

// ============================================================================
//  静态成员变量初始化
// ============================================================================

std::map<uint16_t, std::string> NetworkUtils::s_well_known_ports;
bool NetworkUtils::s_initialized = false;

// ============================================================================
//  Socket初始化和清理
// ============================================================================

bool NetworkUtils::initializeNetwork() {
#ifdef _WIN32
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        return false;
    }
    
    if (LOBYTE(wsaData.wVersion) != 2 || HIBYTE(wsaData.wVersion) != 2) {
        WSACleanup();
        return false;
    }
#endif
    return true;
}

void NetworkUtils::cleanupNetwork() {
#ifdef _WIN32
    WSACleanup();
#endif
}

// ============================================================================
//  IP地址处理
// ============================================================================

bool NetworkUtils::isValidIP(const std::string& ip) {
    return isValidIPv4(ip) || isValidIPv6(ip);
}

bool NetworkUtils::isValidIPv4(const std::string& ip) {
    struct sockaddr_in sa;
    return inet_pton(AF_INET, ip.c_str(), &(sa.sin_addr)) == 1;
}

bool NetworkUtils::isValidIPv6(const std::string& ip) {
    struct sockaddr_in6 sa;
    return inet_pton(AF_INET6, ip.c_str(), &(sa.sin6_addr)) == 1;
}

uint32_t NetworkUtils::ipToUint32(const std::string& ip) {
    struct in_addr addr;
    if (inet_pton(AF_INET, ip.c_str(), &addr) == 1) {
        return addr.s_addr;
    }
    return 0;
}

std::string NetworkUtils::uint32ToIP(uint32_t ip) {
    char buffer[INET_ADDRSTRLEN];
    struct in_addr addr;
    addr.s_addr = ip;
    if (inet_ntop(AF_INET, &addr, buffer, INET_ADDRSTRLEN) != nullptr) {
        return std::string(buffer);
    }
    return "";
}

std::vector<std::string> NetworkUtils::resolveHostname(const std::string& hostname) {
    std::vector<std::string> results;
    
    struct addrinfo hints, *res, *p;
    int status;
    char ipstr[INET6_ADDRSTRLEN];
    
    std::memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    
    if ((status = getaddrinfo(hostname.c_str(), nullptr, &hints, &res)) != 0) {
        return results;
    }
    
    for (p = res; p != nullptr; p = p->ai_next) {
        void* addr;
        if (p->ai_family == AF_INET) {
            struct sockaddr_in* ipv4 = (struct sockaddr_in*)p->ai_addr;
            addr = &(ipv4->sin_addr);
        } else {
            struct sockaddr_in6* ipv6 = (struct sockaddr_in6*)p->ai_addr;
            addr = &(ipv6->sin6_addr);
        }
        
        inet_ntop(p->ai_family, addr, ipstr, sizeof ipstr);
        results.push_back(std::string(ipstr));
    }
    
    freeaddrinfo(res);
    return results;
}

std::vector<std::string> NetworkUtils::getLocalIPs() {
    std::vector<std::string> results;
    
#ifdef _WIN32
    // Windows实现
    char hostname[256];
    if (gethostname(hostname, sizeof(hostname)) == 0) {
        struct hostent* host = gethostbyname(hostname);
        if (host != nullptr) {
            for (int i = 0; host->h_addr_list[i] != nullptr; ++i) {
                struct in_addr addr;
                std::memcpy(&addr, host->h_addr_list[i], sizeof(struct in_addr));
                results.push_back(inet_ntoa(addr));
            }
        }
    }
#else
    // Linux/Unix实现
    struct ifaddrs* ifaddr, *ifa;
    int family, s;
    char host[NI_MAXHOST];
    
    if (getifaddrs(&ifaddr) == -1) {
        return results;
    }
    
    for (ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr) continue;
        
        family = ifa->ifa_addr->sa_family;
        
        if (family == AF_INET || family == AF_INET6) {
            s = getnameinfo(ifa->ifa_addr,
                            (family == AF_INET) ? sizeof(struct sockaddr_in) :
                            sizeof(struct sockaddr_in6),
                            host, NI_MAXHOST,
                            nullptr, 0, NI_NUMERICHOST);
            if (s == 0) {
                // 排除回环地址
                if (std::string(host) != "127.0.0.1" && 
                    std::string(host) != "::1") {
                    results.push_back(std::string(host));
                }
            }
        }
    }
    
    freeifaddrs(ifaddr);
#endif
    
    return results;
}

// ============================================================================
//  CIDR网段处理
// ============================================================================

bool NetworkUtils::isValidCIDR(const std::string& cidr) {
    size_t slashPos = cidr.find('/');
    if (slashPos == std::string::npos) {
        return false;
    }
    
    std::string ipPart = cidr.substr(0, slashPos);
    std::string maskPart = cidr.substr(slashPos + 1);
    
    if (!isValidIPv4(ipPart)) {
        return false;
    }
    
    try {
        int mask = std::stoi(maskPart);
        if (mask < 0 || mask > 32) {
            return false;
        }
    } catch (...) {
        return false;
    }
    
    return true;
}

std::vector<std::string> NetworkUtils::parseCIDR(const std::string& cidr) {
    std::vector<std::string> results;
    
    if (!isValidCIDR(cidr)) {
        return results;
    }
    
    size_t slashPos = cidr.find('/');
    std::string ipPart = cidr.substr(0, slashPos);
    int mask = std::stoi(cidr.substr(slashPos + 1));
    
    uint32_t ip = ipToUint32(ipPart);
    uint32_t netmask = mask == 0 ? 0 : (0xFFFFFFFF << (32 - mask));
    uint32_t network = ip & netmask;
    uint32_t broadcast = network | (~netmask);
    
    // 转换为主机字节序进行遍历
    uint32_t network_host = ntohl(network);
    uint32_t broadcast_host = ntohl(broadcast);
    
    // 排除网络地址和广播地址（除了/32）
    if (mask == 32) {
        results.push_back(uint32ToIP(network));
    } else {
        for (uint32_t i = network_host + 1; i < broadcast_host; ++i) {
            uint32_t ip_net = htonl(i);
            results.push_back(uint32ToIP(ip_net));
        }
    }
    
    return results;
}

std::string NetworkUtils::getNetworkAddress(const std::string& cidr) {
    if (!isValidCIDR(cidr)) {
        return "";
    }
    
    size_t slashPos = cidr.find('/');
    std::string ipPart = cidr.substr(0, slashPos);
    int mask = std::stoi(cidr.substr(slashPos + 1));
    
    uint32_t ip = ipToUint32(ipPart);
    uint32_t netmask = mask == 0 ? 0 : (0xFFFFFFFF << (32 - mask));
    uint32_t network = ip & netmask;
    
    return uint32ToIP(network);
}

std::string NetworkUtils::getBroadcastAddress(const std::string& cidr) {
    if (!isValidCIDR(cidr)) {
        return "";
    }
    
    size_t slashPos = cidr.find('/');
    std::string ipPart = cidr.substr(0, slashPos);
    int mask = std::stoi(cidr.substr(slashPos + 1));
    
    uint32_t ip = ipToUint32(ipPart);
    uint32_t netmask = mask == 0 ? 0 : (0xFFFFFFFF << (32 - mask));
    uint32_t broadcast = ip | (~netmask);
    
    return uint32ToIP(broadcast);
}

bool NetworkUtils::isIPInRange(const std::string& ip, const std::string& cidr) {
    if (!isValidIPv4(ip) || !isValidCIDR(cidr)) {
        return false;
    }
    
    size_t slashPos = cidr.find('/');
    std::string ipPart = cidr.substr(0, slashPos);
    int mask = std::stoi(cidr.substr(slashPos + 1));
    
    uint32_t target_ip = ipToUint32(ip);
    uint32_t network_ip = ipToUint32(ipPart);
    uint32_t netmask = mask == 0 ? 0 : (0xFFFFFFFF << (32 - mask));
    
    return (target_ip & netmask) == (network_ip & netmask);
}

// ============================================================================
//  Socket操作
// ============================================================================

SocketType NetworkUtils::createTCPSocket(bool blocking) {
    SocketType sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (sock == INVALID_SOCKET_VALUE) {
        return INVALID_SOCKET_VALUE;
    }
    
    if (!blocking) {
        if (!setNonBlocking(sock)) {
            closeSocket(sock);
            return INVALID_SOCKET_VALUE;
        }
    }
    
    return sock;
}

SocketType NetworkUtils::createUDPSocket(bool blocking) {
    SocketType sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCKET_VALUE) {
        return INVALID_SOCKET_VALUE;
    }
    
    if (!blocking) {
        if (!setNonBlocking(sock)) {
            closeSocket(sock);
            return INVALID_SOCKET_VALUE;
        }
    }
    
    return sock;
}

SocketType NetworkUtils::createRawSocket(int protocol) {
#ifdef _WIN32
    // Windows原始Socket需要管理员权限和特殊设置
    SocketType sock = socket(AF_INET, SOCK_RAW, protocol);
    if (sock == INVALID_SOCKET_VALUE) {
        return INVALID_SOCKET_VALUE;
    }
    
    // 设置IP_HDRINCL选项
    int optval = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, (char*)&optval, sizeof(optval)) == SOCKET_ERROR_VALUE) {
        closeSocket(sock);
        return INVALID_SOCKET_VALUE;
    }
    
    return sock;
#else
    SocketType sock = socket(AF_INET, SOCK_RAW, protocol);
    if (sock == INVALID_SOCKET_VALUE) {
        return INVALID_SOCKET_VALUE;
    }
    
    int optval = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &optval, sizeof(optval)) == -1) {
        closeSocket(sock);
        return INVALID_SOCKET_VALUE;
    }
    
    return sock;
#endif
}

void NetworkUtils::closeSocket(SocketType sock) {
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
}

bool NetworkUtils::setNonBlocking(SocketType sock) {
#ifdef _WIN32
    u_long mode = 1;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags == -1) {
        return false;
    }
    return fcntl(sock, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

bool NetworkUtils::setSocketTimeout(SocketType sock, int timeout_ms) {
#ifdef _WIN32
    DWORD timeout = timeout_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout)) != 0) {
        return false;
    }
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout)) != 0) {
        return false;
    }
    return true;
#else
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
        return false;
    }
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) {
        return false;
    }
    return true;
#endif
}

bool NetworkUtils::setReuseAddr(SocketType sock, bool reuse) {
    int optval = reuse ? 1 : 0;
#ifdef _WIN32
    return setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char*)&optval, sizeof(optval)) == 0;
#else
    return setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval)) == 0;
#endif
}

// ============================================================================
//  连接操作
// ============================================================================

bool NetworkUtils::connectWithTimeout(SocketType sock, 
                                         const std::string& ip,
                                         uint16_t port,
                                         int timeout_ms) {
    struct sockaddr_in server_addr;
    std::memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(port);
    
    if (inet_pton(AF_INET, ip.c_str(), &(server_addr.sin_addr)) != 1) {
        return false;
    }
    
    int result = connect(sock, (struct sockaddr*)&server_addr, sizeof(server_addr));
    
#ifdef _WIN32
    if (result == SOCKET_ERROR_VALUE) {
        int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) {
            return false;
        }
    }
#else
    if (result == -1) {
        if (errno != EINPROGRESS) {
            return false;
        }
    }
#endif
    
    return isSocketWritable(sock, timeout_ms);
}

bool NetworkUtils::isSocketWritable(SocketType sock, int timeout_ms) {
    fd_set writefds;
    struct timeval tv;
    
    FD_ZERO(&writefds);
    FD_SET(sock, &writefds);
    
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    int result = select(
#ifdef _WIN32
        0,
#else
        (int)sock + 1,
#endif
        nullptr,
        &writefds,
        nullptr,
        &tv
    );
    
    if (result <= 0) {
        return false;
    }
    
    if (!FD_ISSET(sock, &writefds)) {
        return false;
    }
    
    // 检查是否有错误
    int error = 0;
    socklen_t len = sizeof(error);
    
#ifdef _WIN32
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&error, &len) == 0) {
        return error == 0;
    }
#else
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &len) == 0) {
        return error == 0;
    }
#endif
    
    return false;
}

bool NetworkUtils::isSocketReadable(SocketType sock, int timeout_ms) {
    fd_set readfds;
    struct timeval tv;
    
    FD_ZERO(&readfds);
    FD_SET(sock, &readfds);
    
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    
    int result = select(
#ifdef _WIN32
        0,
#else
        (int)sock + 1,
#endif
        &readfds,
        nullptr,
        nullptr,
        &tv
    );
    
    return result > 0 && FD_ISSET(sock, &readfds);
}

// ============================================================================
//  数据收发
// ============================================================================

ssize_t NetworkUtils::sendData(SocketType sock, 
                                 const void* data, 
                                 size_t size,
                                 int flags) {
    return send(sock, (const char*)data, (int)size, flags);
}

ssize_t NetworkUtils::receiveData(SocketType sock,
                                     void* buffer,
                                     size_t size,
                                     int flags) {
    return recv(sock, (char*)buffer, (int)size, flags);
}

ssize_t NetworkUtils::receiveWithTimeout(SocketType sock,
                                            void* buffer,
                                            size_t size,
                                            int timeout_ms) {
    if (!isSocketReadable(sock, timeout_ms)) {
        return -1;
    }
    
    return receiveData(sock, buffer, size);
}

// ============================================================================
//  校验和计算
// ============================================================================

uint16_t NetworkUtils::calculateChecksum(const void* data, int len) {
    const uint16_t* ptr = (const uint16_t*)data;
    uint32_t sum = 0;
    
    for (; len > 1; len -= 2) {
        sum += *ptr++;
    }
    
    if (len == 1) {
        sum += *(const uint8_t*)ptr;
    }
    
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    
    return (uint16_t)(~sum);
}

uint16_t NetworkUtils::calculateTCPChecksum(const TcpHeader& tcp_header,
                                                const std::string& src_ip,
                                                const std::string& dst_ip,
                                                const void* payload,
                                                size_t payload_len) {
    IPv4PseudoHeader pseudo;
    pseudo.ip_src = ipToUint32(src_ip);
    pseudo.ip_dst = ipToUint32(dst_ip);
    pseudo.zero = 0;
    pseudo.protocol = IPPROTO_TCP;
    pseudo.tcp_len = htons(sizeof(TcpHeader) + payload_len);
    
    // 计算伪头部校验和
    uint32_t sum = 0;
    const uint16_t* ptr;
    
    // 伪头部
    ptr = (const uint16_t*)&pseudo;
    for (size_t i = 0; i < sizeof(IPv4PseudoHeader) / 2; ++i) {
        sum += *ptr++;
    }
    
    // TCP头部
    ptr = (const uint16_t*)&tcp_header;
    for (size_t i = 0; i < sizeof(TcpHeader) / 2; ++i) {
        sum += *ptr++;
    }
    
    // 载荷
    if (payload != nullptr && payload_len > 0) {
        ptr = (const uint16_t*)payload;
        for (size_t i = 0; i < payload_len / 2; ++i) {
            sum += *ptr++;
        }
        if (payload_len % 2 != 0) {
            sum += *((const uint8_t*)ptr);
        }
    }
    
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    
    return (uint16_t)(~sum);
}

uint16_t NetworkUtils::calculateUDPChecksum(const UdpHeader& udp_header,
                                                const std::string& src_ip,
                                                const std::string& dst_ip,
                                                const void* payload,
                                                size_t payload_len) {
    IPv4PseudoHeader pseudo;
    pseudo.ip_src = ipToUint32(src_ip);
    pseudo.ip_dst = ipToUint32(dst_ip);
    pseudo.zero = 0;
    pseudo.protocol = IPPROTO_UDP;
    pseudo.tcp_len = htons(sizeof(UdpHeader) + payload_len);
    
    uint32_t sum = 0;
    const uint16_t* ptr;
    
    // 伪头部
    ptr = (const uint16_t*)&pseudo;
    for (size_t i = 0; i < sizeof(IPv4PseudoHeader) / 2; ++i) {
        sum += *ptr++;
    }
    
    // UDP头部
    ptr = (const uint16_t*)&udp_header;
    for (size_t i = 0; i < sizeof(UdpHeader) / 2; ++i) {
        sum += *ptr++;
    }
    
    // 载荷
    if (payload != nullptr && payload_len > 0) {
        ptr = (const uint16_t*)payload;
        for (size_t i = 0; i < payload_len / 2; ++i) {
            sum += *ptr++;
        }
        if (payload_len % 2 != 0) {
            sum += *((const uint8_t*)ptr);
        }
    }
    
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    
    return (uint16_t)(~sum);
}

// ============================================================================
//  数据包构造
// ============================================================================

std::vector<uint8_t> NetworkUtils::buildSYNPacket(const std::string& src_ip,
                                                      uint16_t src_port,
                                                      const std::string& dst_ip,
                                                      uint16_t dst_port,
                                                      uint32_t seq_num,
                                                      uint16_t win_size) {
    TcpHeader tcp;
    std::memset(&tcp, 0, sizeof(tcp));
    
    tcp.th_sport = htons(src_port);
    tcp.th_dport = htons(dst_port);
    tcp.th_seq = htonl(seq_num);
    tcp.th_ack = 0;
    tcp.th_offx2 = (sizeof(TcpHeader) / 4) << 4; // 数据偏移
    tcp.th_flags = TcpHeader::TH_SYN;
    tcp.th_win = htons(win_size);
    tcp.th_sum = 0;
    tcp.th_urp = 0;
    
    // 计算校验和
    tcp.th_sum = calculateTCPChecksum(tcp, src_ip, dst_ip);
    
    std::vector<uint8_t> packet(sizeof(TcpHeader));
    std::memcpy(packet.data(), &tcp, sizeof(TcpHeader));
    
    return packet;
}

std::vector<uint8_t> NetworkUtils::buildFINPacket(const std::string& src_ip,
                                                      uint16_t src_port,
                                                      const std::string& dst_ip,
                                                      uint16_t dst_port,
                                                      uint32_t seq_num) {
    TcpHeader tcp;
    std::memset(&tcp, 0, sizeof(tcp));
    
    tcp.th_sport = htons(src_port);
    tcp.th_dport = htons(dst_port);
    tcp.th_seq = htonl(seq_num);
    tcp.th_ack = 0;
    tcp.th_offx2 = (sizeof(TcpHeader) / 4) << 4;
    tcp.th_flags = TcpHeader::TH_FIN;
    tcp.th_win = htons(65535);
    tcp.th_sum = 0;
    tcp.th_urp = 0;
    
    tcp.th_sum = calculateTCPChecksum(tcp, src_ip, dst_ip);
    
    std::vector<uint8_t> packet(sizeof(TcpHeader));
    std::memcpy(packet.data(), &tcp, sizeof(TcpHeader));
    
    return packet;
}

std::vector<uint8_t> NetworkUtils::buildXMASPacket(const std::string& src_ip,
                                                       uint16_t src_port,
                                                       const std::string& dst_ip,
                                                       uint16_t dst_port,
                                                       uint32_t seq_num) {
    TcpHeader tcp;
    std::memset(&tcp, 0, sizeof(tcp));
    
    tcp.th_sport = htons(src_port);
    tcp.th_dport = htons(dst_port);
    tcp.th_seq = htonl(seq_num);
    tcp.th_ack = 0;
    tcp.th_offx2 = (sizeof(TcpHeader) / 4) << 4;
    tcp.th_flags = TcpHeader::TH_FIN | TcpHeader::TH_URG | TcpHeader::TH_PUSH;
    tcp.th_win = htons(65535);
    tcp.th_sum = 0;
    tcp.th_urp = 0;
    
    tcp.th_sum = calculateTCPChecksum(tcp, src_ip, dst_ip);
    
    std::vector<uint8_t> packet(sizeof(TcpHeader));
    std::memcpy(packet.data(), &tcp, sizeof(TcpHeader));
    
    return packet;
}

std::vector<uint8_t> NetworkUtils::buildNULLPacket(const std::string& src_ip,
                                                       uint16_t src_port,
                                                       const std::string& dst_ip,
                                                       uint16_t dst_port,
                                                       uint32_t seq_num) {
    TcpHeader tcp;
    std::memset(&tcp, 0, sizeof(tcp));
    
    tcp.th_sport = htons(src_port);
    tcp.th_dport = htons(dst_port);
    tcp.th_seq = htonl(seq_num);
    tcp.th_ack = 0;
    tcp.th_offx2 = (sizeof(TcpHeader) / 4) << 4;
    tcp.th_flags = 0; // 无标志位
    tcp.th_win = htons(65535);
    tcp.th_sum = 0;
    tcp.th_urp = 0;
    
    tcp.th_sum = calculateTCPChecksum(tcp, src_ip, dst_ip);
    
    std::vector<uint8_t> packet(sizeof(TcpHeader));
    std::memcpy(packet.data(), &tcp, sizeof(TcpHeader));
    
    return packet;
}

std::vector<uint8_t> NetworkUtils::buildACKPacket(const std::string& src_ip,
                                                      uint16_t src_port,
                                                      const std::string& dst_ip,
                                                      uint16_t dst_port,
                                                      uint32_t seq_num,
                                                      uint32_t ack_num) {
    TcpHeader tcp;
    std::memset(&tcp, 0, sizeof(tcp));
    
    tcp.th_sport = htons(src_port);
    tcp.th_dport = htons(dst_port);
    tcp.th_seq = htonl(seq_num);
    tcp.th_ack = htonl(ack_num);
    tcp.th_offx2 = (sizeof(TcpHeader) / 4) << 4;
    tcp.th_flags = TcpHeader::TH_ACK;
    tcp.th_win = htons(65535);
    tcp.th_sum = 0;
    tcp.th_urp = 0;
    
    tcp.th_sum = calculateTCPChecksum(tcp, src_ip, dst_ip);
    
    std::vector<uint8_t> packet(sizeof(TcpHeader));
    std::memcpy(packet.data(), &tcp, sizeof(TcpHeader));
    
    return packet;
}

std::vector<uint8_t> NetworkUtils::buildICMPEchoPacket(uint16_t id,
                                                           uint16_t seq,
                                                           const std::string& payload) {
    IcmpHeader icmp;
    std::memset(&icmp, 0, sizeof(icmp));
    
    icmp.icmp_type = IcmpHeader::ICMP_ECHO;
    icmp.icmp_code = 0;
    icmp.icmp_sum = 0;
    icmp.icmp_id = htons(id);
    icmp.icmp_seq = htons(seq);
    
    // 构建完整数据包
    size_t total_size = sizeof(IcmpHeader) + payload.size();
    std::vector<uint8_t> packet(total_size);
    
    std::memcpy(packet.data(), &icmp, sizeof(IcmpHeader));
    if (!payload.empty()) {
        std::memcpy(packet.data() + sizeof(IcmpHeader), 
                     payload.data(), 
                     payload.size());
    }
    
    // 计算校验和
    icmp.icmp_sum = calculateChecksum(packet.data(), (int)packet.size());
    std::memcpy(packet.data(), &icmp, sizeof(IcmpHeader));
    
    return packet;
}

// ============================================================================
//  解析响应
// ============================================================================

bool NetworkUtils::parseTCPResponse(const std::vector<uint8_t>& packet,
                                       std::string& src_ip,
                                       std::string& dst_ip,
                                       uint16_t& src_port,
                                       uint16_t& dst_port,
                                       uint8_t& flags,
                                       uint32_t& seq_num,
                                       uint32_t& ack_num) {
    if (packet.size() < 20) {
        return false;
    }
    
    // 解析IP头部（前20字节）
    uint8_t ip_header_len = (packet[0] & 0x0F) * 4;
    
    if (packet.size() < ip_header_len + 20) {
        return false;
    }
    
    // 提取源IP和目标IP
    char ip_buf[INET_ADDRSTRLEN];
    struct in_addr addr;
    
    std::memcpy(&addr, &packet[12], 4);
    src_ip = inet_ntop(AF_INET, &addr, ip_buf, INET_ADDRSTRLEN) ? ip_buf : "";
    
    std::memcpy(&addr, &packet[16], 4);
    dst_ip = inet_ntop(AF_INET, &addr, ip_buf, INET_ADDRSTRLEN) ? ip_buf : "";
    
    // 解析TCP头部
    const uint8_t* tcp_data = packet.data() + ip_header_len;
    
    src_port = ntohs(*(uint16_t*)&tcp_data[0]);
    dst_port = ntohs(*(uint16_t*)&tcp_data[2]);
    seq_num = ntohl(*(uint32_t*)&tcp_data[4]);
    ack_num = ntohl(*(uint32_t*)&tcp_data[8]);
    flags = tcp_data[13];
    
    return true;
}

bool NetworkUtils::parseICMPResponse(const std::vector<uint8_t>& packet,
                                        std::string& src_ip,
                                        uint8_t& type,
                                        uint8_t& code,
                                        uint16_t& id,
                                        uint16_t& seq) {
    if (packet.size() < 20) {
        return false;
    }
    
    uint8_t ip_header_len = (packet[0] & 0x0F) * 4;
    
    if (packet.size() < ip_header_len + 8) {
        return false;
    }
    
    // 提取源IP
    char ip_buf[INET_ADDRSTRLEN];
    struct in_addr addr;
    std::memcpy(&addr, &packet[12], 4);
    src_ip = inet_ntop(AF_INET, &addr, ip_buf, INET_ADDRSTRLEN) ? ip_buf : "";
    
    // 解析ICMP头部
    const uint8_t* icmp_data = packet.data() + ip_header_len;
    
    type = icmp_data[0];
    code = icmp_data[1];
    id = ntohs(*(uint16_t*)&icmp_data[4]);
    seq = ntohs(*(uint16_t*)&icmp_data[6]);
    
    return true;
}

// ============================================================================
//  端口信息
// ============================================================================

void NetworkUtils::initializeWellKnownPorts() {
    if (s_initialized) {
        return;
    }
    
    // 初始化知名端口映射
    s_well_known_ports[21] = "ftp";
    s_well_known_ports[22] = "ssh";
    s_well_known_ports[23] = "telnet";
    s_well_known_ports[25] = "smtp";
    s_well_known_ports[53] = "domain";
    s_well_known_ports[67] = "dhcps";
    s_well_known_ports[68] = "dhcpc";
    s_well_known_ports[69] = "tftp";
    s_well_known_ports[80] = "http";
    s_well_known_ports[88] = "kerberos";
    s_well_known_ports[110] = "pop3";
    s_well_known_ports[111] = "rpcbind";
    s_well_known_ports[113] = "ident";
    s_well_known_ports[119] = "nntp";
    s_well_known_ports[123] = "ntp";
    s_well_known_ports[135] = "msrpc";
    s_well_known_ports[137] = "netbios-ns";
    s_well_known_ports[138] = "netbios-dgm";
    s_well_known_ports[139] = "netbios-ssn";
    s_well_known_ports[143] = "imap";
    s_well_known_ports[161] = "snmp";
    s_well_known_ports[162] = "snmptrap";
    s_well_known_ports[179] = "bgp";
    s_well_known_ports[194] = "irc";
    s_well_known_ports[389] = "ldap";
    s_well_known_ports[443] = "https";
    s_well_known_ports[445] = "microsoft-ds";
    s_well_known_ports[465] = "smtps";
    s_well_known_ports[514] = "shell";
    s_well_known_ports[515] = "printer";
    s_well_known_ports[546] = "dhcpv6-client";
    s_well_known_ports[547] = "dhcpv6-server";
    s_well_known_ports[587] = "submission";
    s_well_known_ports[631] = "ipp";
    s_well_known_ports[636] = "ldaps";
    s_well_known_ports[873] = "rsync";
    s_well_known_ports[989] = "ftps-data";
    s_well_known_ports[990] = "ftps";
    s_well_known_ports[993] = "imaps";
    s_well_known_ports[995] = "pop3s";
    s_well_known_ports[1080] = "socks";
    s_well_known_ports[1433] = "ms-sql-s";
    s_well_known_ports[1434] = "ms-sql-m";
    s_well_known_ports[1521] = "oracle";
    s_well_known_ports[1723] = "pptp";
    s_well_known_ports[1863] = "msnp";
    s_well_known_ports[1883] = "mqtt";
    s_well_known_ports[2049] = "nfs";
    s_well_known_ports[2375] = "docker";
    s_well_known_ports[2376] = "docker-tls";
    s_well_known_ports[3000] = "http-alt";
    s_well_known_ports[3306] = "mysql";
    s_well_known_ports[3389] = "ms-wbt-server";
    s_well_known_ports[4444] = "metasploit";
    s_well_known_ports[5000] = "upnp";
    s_well_known_ports[5060] = "sip";
    s_well_known_ports[5061] = "sips";
    s_well_known_ports[5432] = "postgresql";
    s_well_known_ports[5672] = "amqp";
    s_well_known_ports[5900] = "vnc";
    s_well_known_ports[5984] = "couchdb";
    s_well_known_ports[6379] = "redis";
    s_well_known_ports[6443] = "kubernetes";
    s_well_known_ports[7001] = "bea-weblogic";
    s_well_known_ports[8000] = "http-alt";
    s_well_known_ports[8008] = "http-alt";
    s_well_known_ports[8080] = "http-proxy";
    s_well_known_ports[8081] = "blackice-icecap";
    s_well_known_ports[8443] = "https-alt";
    s_well_known_ports[8888] = "sun-answerbook";
    s_well_known_ports[9000] = "cslistener";
    s_well_known_ports[9090] = "websm";
    s_well_known_ports[9200] = "elasticsearch";
    s_well_known_ports[11211] = "memcached";
    s_well_known_ports[27017] = "mongodb";
    
    s_initialized = true;
}

std::string NetworkUtils::getWellKnownService(uint16_t port, 
                                                 const std::string& protocol) {
    initializeWellKnownPorts();
    
    auto it = s_well_known_ports.find(port);
    if (it != s_well_known_ports.end()) {
        return it->second;
    }
    
    return "unknown";
}

const std::map<uint16_t, std::string>& NetworkUtils::getWellKnownPorts() {
    initializeWellKnownPorts();
    return s_well_known_ports;
}

// ============================================================================
//  随机数生成
// ============================================================================

uint16_t NetworkUtils::generateRandomPort(uint16_t min, uint16_t max) {
    static std::mt19937 gen(
        std::chrono::high_resolution_clock::now().time_since_epoch().count()
    );
    std::uniform_int_distribution<uint16_t> dist(min, max);
    return dist(gen);
}

uint32_t NetworkUtils::generateRandomSeqNum() {
    static std::mt19937 gen(
        std::chrono::high_resolution_clock::now().time_since_epoch().count()
    );
    std::uniform_int_distribution<uint32_t> dist(1, 0xFFFFFFFF);
    return dist(gen);
}

// ============================================================================
//  私有辅助方法
// ============================================================================

int NetworkUtils::getLastSocketError() {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

} // namespace portscanner

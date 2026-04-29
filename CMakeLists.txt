# ============================================================================
#  PortScanner - 网络端口扫描与服务探测工具
#  CMake构建配置文件
# ============================================================================

cmake_minimum_required(VERSION 3.15)

# 项目名称和版本
project(PortScanner
    VERSION 1.0.0
    DESCRIPTION "Network Port Scanner & Service Detection Tool"
    LANGUAGES CXX
)

# 设置C++标准
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# 设置构建类型（如果未指定）
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# ============================================================================
#  编译选项
# ============================================================================

# 通用编译选项
if(MSVC)
    # MSVC编译选项
    add_compile_options(
        /W4           # 警告级别4
        /WX-          # 警告不视为错误
        /O2           # 优化速度
        /EHsc         # C++异常处理
        /MP           # 并行编译
    )
    
    # 定义宏
    add_compile_definitions(
        _CRT_SECURE_NO_WARNINGS
        _WINSOCK_DEPRECATED_NO_WARNINGS
        WIN32_LEAN_AND_MEAN
    )
else()
    # GCC/Clang编译选项
    add_compile_options(
        -Wall          # 启用所有警告
        -Wextra        # 额外警告
        -O2            # 优化速度
        -pthread       # 多线程支持
    )
    
    # Debug模式选项
    set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
    
    # Release模式选项
    set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")
endif()

# ============================================================================
#  包含目录
# ============================================================================

include_directories(
    ${PROJECT_SOURCE_DIR}/include
)

# ============================================================================
#  源文件
# ============================================================================

set(SOURCES
    src/main.cpp
    src/network_utils.cpp
    src/config_manager.cpp
    src/task_manager.cpp
    src/service_detector.cpp
    src/result_exporter.cpp
)

set(HEADERS
    include/types.h
    include/network_utils.h
    include/config_manager.h
    include/task_manager.h
    include/service_detector.h
    include/result_exporter.h
)

# ============================================================================
#  可执行文件
# ============================================================================

add_executable(portscanner ${SOURCES} ${HEADERS})

# ============================================================================
#  链接库
# ============================================================================

if(WIN32)
    # Windows特定库
    target_link_libraries(portscanner PRIVATE
        ws2_32      # Winsock2
        iphlpapi    # IP Helper API
    )
else()
    # Linux/Unix特定库
    target_link_libraries(portscanner PRIVATE
        pthread     # POSIX线程
    )
endif()

# ============================================================================
#  目标属性
# ============================================================================

set_target_properties(portscanner PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR}/bin
    ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR}/lib
    LIBRARY_OUTPUT_DIRECTORY ${PROJECT_SOURCE_DIR}/lib
)

# ============================================================================
#  安装规则
# ============================================================================

install(TARGETS portscanner
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

install(DIRECTORY include/
    DESTINATION include
    FILES_MATCHING PATTERN "*.h"
)

install(DIRECTORY config/
    DESTINATION share/portscanner/config
    FILES_MATCHING PATTERN "*.json" PATTERN "*.conf"
)

install(DIRECTORY data/
    DESTINATION share/portscanner/data
    FILES_MATCHING PATTERN "*.json"
)

# ============================================================================
#  打包配置（CPack）
# ============================================================================

set(CPACK_PACKAGE_NAME "PortScanner")
set(CPACK_PACKAGE_VENDOR "PortScanner Team")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Network Port Scanner & Service Detection Tool")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})

set(CPACK_RESOURCE_FILE_LICENSE "${PROJECT_SOURCE_DIR}/LICENSE")
set(CPACK_RESOURCE_FILE_README "${PROJECT_SOURCE_DIR}/README.md")

if(WIN32)
    set(CPACK_GENERATOR "NSIS;ZIP")
else()
    set(CPACK_GENERATOR "TGZ;DEB;RPM")
endif()

include(CPack)

# ============================================================================
#  测试配置
# ============================================================================

enable_testing()

# 添加测试（可选）
# add_test(NAME BasicScan COMMAND portscanner -t 127.0.0.1 -p 80)

# ============================================================================
#  自定义目标
# ============================================================================

# 代码格式化目标（需要clang-format）
add_custom_target(format
    COMMAND clang-format -i ${SOURCES} ${HEADERS}
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
    COMMENT "Formatting source code with clang-format"
)

# 静态分析目标（需要cppcheck）
add_custom_target(analyze
    COMMAND cppcheck --enable=all --std=c++17 ${SOURCES} ${HEADERS}
    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
    COMMENT "Running static analysis with cppcheck"
)

# ============================================================================
#  状态输出
# ============================================================================

message(STATUS "================================================")
message(STATUS "  PortScanner v${PROJECT_VERSION}")
message(STATUS "================================================")
message(STATUS "  Build Type:       ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ Standard:     ${CMAKE_CXX_STANDARD}")
message(STATUS "  Compiler:         ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "  Compiler Version: ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  Platform:         ${CMAKE_SYSTEM_NAME}")
message(STATUS "  Output Dir:       ${PROJECT_SOURCE_DIR}/bin")
message(STATUS "================================================")

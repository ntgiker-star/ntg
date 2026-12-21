cmake_minimum_required(VERSION 3.22.1)
project(pspport_native LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE GENERATED_SRC CONFIGURE_DEPENDS "generated/*.cpp")
file(GLOB_RECURSE RUNTIME_SRC   CONFIGURE_DEPENDS "runtime/*.cpp")

add_library(main SHARED
    main.cpp
    ${GENERATED_SRC}
    ${RUNTIME_SRC}
)

target_include_directories(main PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/generated
    ${CMAKE_CURRENT_SOURCE_DIR}/runtime
)

find_library(log-lib log)
find_library(android-lib android)
find_library(egl-lib EGL)
find_library(gles3-lib GLESv3)

target_link_libraries(main
    ${log-lib}
    ${android-lib}
    ${egl-lib}
    ${gles3-lib}
)

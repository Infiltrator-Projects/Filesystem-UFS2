cmake_minimum_required(VERSION 3.20)
# VERSION is the single source of truth for the package and runtime worker.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" UFS2_VERSION LIMIT_COUNT 1)
if(NOT UFS2_VERSION MATCHES "^[0-9]+[.][0-9]+[.][0-9]+$")
  message(FATAL_ERROR "VERSION must contain a semantic version (major.minor.patch)")
endif()
project(FilesystemUFS2 VERSION ${UFS2_VERSION} LANGUAGES C)
include(CTest)
include(FetchContent)
find_package(OpenSSL REQUIRED)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
 GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
 GIT_TAG 2ae380271b60df3b68f12fec36ec495ef4c0abb9)
FetchContent_MakeAvailable(infiltratr_common)
# Common is a link-time dependency; its development files must not be installed
# by this standalone filesystem package.
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h" "#define LD_VERSION \"${PROJECT_VERSION}\"\n")
# Source-owned V2 native reader and hosted mutation; no legacy worker linkage.
# Historical worker/formatter and Linux kernel source remain uninstalled.
add_library(ufs-driver SHARED
 native/ufs_native.c
 module/ufs_module.c
 module/ufs2_mutation.c)
set_target_properties(ufs-driver PROPERTIES PREFIX "" OUTPUT_NAME "UFS2" SUFFIX ".so")
target_compile_definitions(ufs-driver PRIVATE
 _GNU_SOURCE _FILE_OFFSET_BITS=64 IFS_UFS_MAJOR=2 IFS_UFS_V2_PRODUCTION=1)
target_compile_options(ufs-driver PRIVATE
 -Wall -Wextra -Wpedantic -Werror -ffunction-sections -fdata-sections -fvisibility=hidden)
target_link_options(ufs-driver PRIVATE
 -Wl,-z,defs -Wl,--gc-sections
 "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
target_include_directories(ufs-driver PRIVATE
 "${CMAKE_CURRENT_SOURCE_DIR}/native" "${CMAKE_CURRENT_SOURCE_DIR}/compat"
 "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_BINARY_DIR}")
# One standalone Common V2 ELF. Boot supplies a read-only host at run time.
target_sources(ufs-driver PRIVATE module/standalone.c
  "${infiltratr_common_SOURCE_DIR}/src/arithmetic.c")
set_source_files_properties(module/standalone.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(ufs-driver PROPERTIES NO_SONAME TRUE)
target_include_directories(ufs-driver PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
target_compile_options(ufs-driver PRIVATE -ffunction-sections -fdata-sections -fvisibility=hidden
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0)
target_link_options(ufs-driver PRIVATE
  -ffreestanding -fno-builtin -fno-stack-protector -fno-tree-loop-distribute-patterns -mno-red-zone -mgeneral-regs-only -fcf-protection=none -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
  -nostdlib -Wl,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,-z,nopack-relative-relocs,-z,max-page-size=4096 -Wl,--gc-sections)
add_custom_command(TARGET ufs-driver POST_BUILD
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check-single-driver.sh" "$<TARGET_FILE:ufs-driver>"
  VERBATIM)

# The installed file remains one hosted shared object: the same freestanding
# V2 ELF is embedded byte-for-byte in its non-allocated BOOT section.


if(BUILD_TESTING)
 add_executable(ufs-native-format-test tests/test_format.c)
 target_include_directories(ufs-native-format-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
 target_link_libraries(ufs-native-format-test PRIVATE ${CMAKE_DL_LIBS})
 target_compile_options(ufs-native-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
 add_test(NAME ufs2-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_media.sh" "$<TARGET_FILE:ufs-native-format-test>" "$<TARGET_FILE:ufs-driver>")
 add_executable(ufs-module-test tests/test_module.c)
 target_include_directories(ufs-module-test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/compat"
  "${CMAKE_CURRENT_SOURCE_DIR}/native")
 target_link_libraries(ufs-module-test PRIVATE ufs-driver InfiltratrCommon::Common)
 add_test(NAME ufs-module-interface COMMAND ufs-module-test)
 add_test(NAME ufs2-only-common-v2-export
   COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_v2_exports.sh"
     "$<TARGET_FILE:ufs-driver>")
endif()
install(TARGETS ufs-driver LIBRARY DESTINATION /System/Libraries/Filesystems)
# Runtime payload: one filesystem shared object and its single PDF manual.
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/UFS2.pdf"
        DESTINATION /System/Resources/Manuals/Filesystems RENAME "UFS2.pdf")

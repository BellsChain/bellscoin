# Copyright (c) 2024-present The Tidecoin developers
# Copyright (c) 2026-present The Bells Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(TryAppendCFlags)

# The implementations in the scheme directories are C. The rest of the build
# compiles C only inside the secp256k1 subtree, so the options for these files
# are collected here in pq_c_interface. Each option is taken over only if the
# C++ build uses it and the C compiler accepts it, so the C files follow the
# decisions made for the C++ files in the top-level CMakeLists.txt.
add_library(pq_c_interface INTERFACE)
target_link_libraries(pq_c_interface INTERFACE sanitize_interface)

get_target_property(pq_cxx_options core_interface INTERFACE_COMPILE_OPTIONS)
if(NOT pq_cxx_options)
  set(pq_cxx_options "")
endif()
foreach(flag IN ITEMS
    -fstack-reuse=none
    -Wstack-protector
    -fstack-protector-all
    -fcf-protection=full
    -fstack-clash-protection
    -mbranch-protection=bti
    -mbranch-protection=standard)
  if(flag IN_LIST pq_cxx_options)
    try_append_c_flags("${flag}" TARGET pq_c_interface)
  endif()
endforeach()
if("-D_FORTIFY_SOURCE=3" IN_LIST pq_cxx_options)
  target_compile_options(pq_c_interface INTERFACE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
endif()
unset(pq_cxx_options)

if(MSVC)
  foreach(flag IN ITEMS /W3 /wd4018 /wd4146 /wd4244 /wd4267 /wd4715 /wd4805)
    try_append_c_flags("${flag}" TARGET pq_c_interface)
  endforeach()
else()
  foreach(flag IN ITEMS -Wall -Wextra -Wgnu "-Wformat -Wformat-security"
      -Wvla -Wredundant-decls -Wdate-time -Wimplicit-fallthrough -Wunreachable-code -Wundef)
    try_append_c_flags("${flag}" TARGET pq_c_interface)
  endforeach()
  try_append_c_flags("-Wunused-parameter" TARGET pq_c_interface
    IF_CHECK_PASSED "-Wno-unused-parameter"
  )
endif()

# APPEND_CPPFLAGS and APPEND_CFLAGS come last on the command line, as
# APPEND_CXXFLAGS does for the C++ files.
string(APPEND CMAKE_C_COMPILE_OBJECT " ${APPEND_CPPFLAGS} ${APPEND_CFLAGS}")

add_library(bells_quantum_c OBJECT EXCLUDE_FROM_ALL
  fips202.c
  falcon512.c
  falcon1024.c
  mldsa44.c
  mldsa65.c
  mldsa87.c
  falcon-512/codec.c
  falcon-512/common.c
  falcon-512/fft.c
  falcon-512/fpr.c
  falcon-512/keygen.c
  falcon-512/pqclean.c
  falcon-512/rng.c
  falcon-512/sign.c
  falcon-512/vrfy.c
  falcon-1024/codec.c
  falcon-1024/common.c
  falcon-1024/fft.c
  falcon-1024/fpr.c
  falcon-1024/keygen.c
  falcon-1024/pqclean.c
  falcon-1024/rng.c
  falcon-1024/sign.c
  falcon-1024/vrfy.c
  ml-dsa-44/ntt.c
  ml-dsa-44/packing.c
  ml-dsa-44/poly.c
  ml-dsa-44/polyvec.c
  ml-dsa-44/reduce.c
  ml-dsa-44/rounding.c
  ml-dsa-44/sign.c
  ml-dsa-44/symmetric-shake.c
  ml-dsa-65/ntt.c
  ml-dsa-65/packing.c
  ml-dsa-65/poly.c
  ml-dsa-65/polyvec.c
  ml-dsa-65/reduce.c
  ml-dsa-65/rounding.c
  ml-dsa-65/sign.c
  ml-dsa-65/symmetric-shake.c
  ml-dsa-87/ntt.c
  ml-dsa-87/packing.c
  ml-dsa-87/poly.c
  ml-dsa-87/polyvec.c
  ml-dsa-87/reduce.c
  ml-dsa-87/rounding.c
  ml-dsa-87/sign.c
  ml-dsa-87/symmetric-shake.c
  ml-kem-512/cbd.c
  ml-kem-512/indcpa.c
  ml-kem-512/kem.c
  ml-kem-512/ntt.c
  ml-kem-512/poly.c
  ml-kem-512/polyvec.c
  ml-kem-512/reduce.c
  ml-kem-512/symmetric-shake.c
  ml-kem-512/verify.c
)
set_target_properties(bells_quantum_c PROPERTIES
  C_STANDARD 11
  C_STANDARD_REQUIRED ON
  C_VISIBILITY_PRESET hidden
)
target_include_directories(bells_quantum_c
  PRIVATE
    ${PROJECT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_link_libraries(bells_quantum_c PRIVATE pq_c_interface)

if(SANITIZERS AND CMAKE_C_COMPILER_ID MATCHES "Clang")
  # PQ arithmetic intentionally uses unsigned wraparound and rotations.
  # Limit exceptions to those optional integer diagnostics; keep ASan, TSan and
  # all undefined-behavior checks (including signed overflow/shifts) enabled.
  set(pq_integer_ignorelist "${PROJECT_SOURCE_DIR}/test/sanitizer_suppressions/pq_integer")
  try_append_c_flags("-fsanitize-ignorelist=\"${pq_integer_ignorelist}\"" TARGET pq_c_interface
    RESULT_VAR c_supports_pq_integer_ignorelist
  )
  if(NOT c_supports_pq_integer_ignorelist)
    message(FATAL_ERROR "Clang did not accept the PQ integer sanitizer exceptions.")
  endif()
  get_target_property(pq_sources bells_quantum_c SOURCES)
  foreach(source IN LISTS pq_sources)
    set_property(SOURCE "${source}" APPEND PROPERTY OBJECT_DEPENDS "${pq_integer_ignorelist}")
  endforeach()
endif()

add_library(bells_quantum STATIC EXCLUDE_FROM_ALL
  randombytes.cpp
  kem.cpp
  $<TARGET_OBJECTS:bells_quantum_c>
)
target_link_libraries(bells_quantum
  PRIVATE
    core_interface
    bitcoin_util
)

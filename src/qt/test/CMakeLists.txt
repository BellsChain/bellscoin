# Copyright (c) 2024-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

set(CMAKE_AUTOMOC_MOC_OPTIONS "-p${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(test_bitcoin-qt
  apptests.cpp
  optiontests.cpp
  rpcnestedtests.cpp
  test_main.cpp
  uritests.cpp
  util.cpp
  ../../init/bitcoin-qt.cpp
)

add_windows_application_manifest(test_bitcoin-qt)

target_link_libraries(test_bitcoin-qt
  core_interface
  bitcoinqt
  test_util
  bitcoin_node
  Boost::headers
  Qt6::Test
)

import_plugins(test_bitcoin-qt)

if(ENABLE_WALLET)
  target_sources(test_bitcoin-qt
    PRIVATE
      addressbooktests.cpp
      wallettests.cpp
      ../../wallet/test/wallet_test_fixture.cpp
  )
endif()

# The test of the compiled translation catalogs compares what Qt returns with
# data that is made here from the catalogs and from the plural rules in
# contrib/translations/languages.json.
if(TARGET Python3::Interpreter)
  include(../locale/ts_files.cmake)
  list(TRANSFORM ts_files PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/../locale/)
  set(translation_tools ${PROJECT_SOURCE_DIR}/contrib/translations)
  add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/translation_test_data.json
    COMMAND Python3::Interpreter -B ${translation_tools}/runtime-data.py --output ${CMAKE_CURRENT_BINARY_DIR}/translation_test_data.json
    DEPENDS
      ${ts_files}
      ${translation_tools}/runtime-data.py
      ${translation_tools}/tslib.py
      ${translation_tools}/languages.json
      ${translation_tools}/project.json
      ${translation_tools}/glossary.json
    VERBATIM
  )
  file(CONFIGURE OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/translation_test_data.qrc
    CONTENT "<RCC><qresource><file>translation_test_data.json</file></qresource></RCC>\n"
  )
  qt6_add_resources(TRANSLATION_TEST_QRC ${CMAKE_CURRENT_BINARY_DIR}/translation_test_data.qrc)
  # Same Qt rcc workaround as in src/qt/CMakeLists.txt (QTBUG-141858).
  get_target_property(warn_flags warn_interface INTERFACE_COMPILE_OPTIONS)
  if("-Wtrailing-whitespace=any" IN_LIST warn_flags)
    set_source_files_properties(${TRANSLATION_TEST_QRC} PROPERTIES COMPILE_OPTIONS -Wno-trailing-whitespace)
  endif()
  unset(warn_flags)
  target_sources(test_bitcoin-qt PRIVATE translationtests.cpp ${TRANSLATION_TEST_QRC})
  if(qt_base_translation_languages)
    list(JOIN qt_base_translation_languages "," expected_languages)
    target_compile_definitions(test_bitcoin-qt PRIVATE QT_BASE_LANGUAGES="${expected_languages}")
  endif()
  target_compile_definitions(test_bitcoin-qt PRIVATE HAVE_TRANSLATION_TEST_DATA)
endif()

add_test(NAME test_bitcoin-qt
  COMMAND test_bitcoin-qt
)
if(WIN32 AND VCPKG_TARGET_TRIPLET)
  set(plugin_path "$<SHELL_PATH:$<PATH:GET_PARENT_PATH,$<PATH:GET_PARENT_PATH,$<TARGET_PROPERTY:Qt6::QWindowsIntegrationPlugin,LOCATION_$<CONFIG>>>>>")
  set_property(TEST test_bitcoin-qt APPEND PROPERTY
    ENVIRONMENT_MODIFICATION
      # On Windows, vcpkg configures Qt with `-opengl dynamic`, which makes
      # the "minimal" platform plugin unusable due to internal Qt bugs.
      QT_QPA_PLATFORM=set:windows
      QT_PLUGIN_PATH=set:${plugin_path}
  )
  unset(plugin_path)
endif()

install_binary_component(test_bitcoin-qt INTERNAL)

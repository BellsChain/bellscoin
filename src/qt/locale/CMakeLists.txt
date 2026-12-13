# Copyright (c) 2025-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(ts_files.cmake)

# -nounfinished: a translation that is marked as unfinished in a catalog is a
# draft that waits for a translator or reviewer (see contrib/translations).
# It is not shipped; the base language or English is shown.
if(Qt6_VERSION VERSION_GREATER_EQUAL 6.7)
  qt6_add_lrelease(TS_FILES ${ts_files} LRELEASE_TARGET bitcoinqt_lrelease OPTIONS -silent -nounfinished)
else()
  qt6_add_lrelease(bitcoinqt TS_FILES ${ts_files} OPTIONS -silent -nounfinished)
endif()

add_dependencies(bitcoinqt bitcoinqt_lrelease)

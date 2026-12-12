# tests/scenarios/CMakeLists.txt
# RECAP-AODV test harness and metrics (contract section 12). C++17, standard
# library + POSIX only: the whole project is C++, so the test tooling is too.
#
# Abdullah: one line in the root CMakeLists.txt is all this needs —
#
#   add_subdirectory(tests/scenarios)
#
# after the root project() call. The binary lands next to the node:
# build/recap_test (build/recap_node is built by the root CMakeLists).

add_executable(recap_test recap_test.cpp)

target_compile_features(recap_test PRIVATE cxx_std_17)
target_compile_options(recap_test PRIVATE -Wall -Wextra -Wpedantic)

set_target_properties(recap_test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
